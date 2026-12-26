//! Numeric leaves: the values in records, each as wide as it needs.

use turbonop_core::{Reader, Result};

use super::leaf;

/// A numeric leaf value.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Numeric {
    /// A signed integer (`LF_CHAR`, `LF_SHORT`, `LF_LONG`, `LF_QUADWORD`).
    Signed(i64),
    /// An unsigned integer: the leaf itself, or `LF_USHORT`, `LF_ULONG`,
    /// `LF_UQUADWORD`.
    Unsigned(u64),
    /// A floating-point value (`LF_REAL32`, `LF_REAL64`).
    Float(f64),
    /// A value kind we do not decode (shown as raw).
    Other(u16),
}

impl Numeric {
    /// The value as an unsigned integer: a signed one's bits, a float's
    /// integer part (saturated), 0 for one not decoded.
    pub fn as_u64(self) -> u64 {
        match self {
            Numeric::Signed(v) => v as u64,
            Numeric::Unsigned(v) => v,
            Numeric::Float(f) => f as u64,
            Numeric::Other(_) => 0,
        }
    }
}

impl std::fmt::Display for Numeric {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Numeric::Signed(v) => write!(f, "{v}"),
            Numeric::Unsigned(v) => write!(f, "{v}"),
            Numeric::Float(v) => write!(f, "{v}"),
            Numeric::Other(k) => write!(f, "<numeric {k:#x}>"),
        }
    }
}

/// The bytes of an `LF_REAL80` value (an x87 extended double).
const REAL80_SIZE: usize = 10;

/// The bytes of an `LF_REAL48` value (a Pascal real).
const REAL48_SIZE: usize = 6;

/// Reads a numeric leaf: a u16 below 0x8000 is the value itself; otherwise
/// it names the type of the value that follows.
pub fn read_numeric(r: &mut Reader<'_>) -> Result<Numeric> {
    let tag = r.u16_le()?;
    if tag < leaf::LF_NUMERIC {
        return Ok(Numeric::Unsigned(u64::from(tag)));
    }
    Ok(match tag {
        leaf::LF_CHAR => Numeric::Signed(i64::from(r.u8()? as i8)),
        leaf::LF_SHORT => Numeric::Signed(i64::from(r.u16_le()? as i16)),
        leaf::LF_USHORT => Numeric::Unsigned(u64::from(r.u16_le()?)),
        leaf::LF_LONG => Numeric::Signed(i64::from(r.u32_le()? as i32)),
        leaf::LF_ULONG => Numeric::Unsigned(u64::from(r.u32_le()?)),
        leaf::LF_QUADWORD => Numeric::Signed(r.u64_le()? as i64),
        leaf::LF_UQUADWORD => Numeric::Unsigned(r.u64_le()?),
        leaf::LF_REAL32 => Numeric::Float(f64::from(f32::from_bits(r.u32_le()?))),
        leaf::LF_REAL64 => Numeric::Float(f64::from_bits(r.u64_le()?)),
        // Values we keep as their leaf only: skip their bytes (`lfReal16`,
        // `lfReal80`, `lfReal128`/`lfOct`/`lfUOct`, `lfReal48`).
        leaf::LF_REAL16 => {
            r.skip(size_of::<u16>())?;
            Numeric::Other(tag)
        }
        leaf::LF_REAL80 => {
            r.skip(REAL80_SIZE)?;
            Numeric::Other(tag)
        }
        leaf::LF_REAL128 | leaf::LF_OCTWORD | leaf::LF_UOCTWORD => {
            r.skip(size_of::<u128>())?;
            Numeric::Other(tag)
        }
        leaf::LF_REAL48 => {
            r.skip(REAL48_SIZE)?;
            Numeric::Other(tag)
        }
        leaf::LF_VARSTRING => {
            let n = usize::from(r.u16_le()?);
            r.skip(n)?;
            Numeric::Other(tag)
        }
        _ => Numeric::Other(tag),
    })
}
