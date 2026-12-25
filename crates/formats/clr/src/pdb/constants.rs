//! Local constants: a `const` in a method, whose value only the debug
//! information has (its uses have been folded).

use std::borrow::Cow;

use turbonop_core::{ErrorKind, Result};

use crate::heaps::BlobIndex;
use crate::metadata::Metadata;
use crate::names::quote_utf16;
use crate::reader::Cursor;
use crate::signature::{Primitive, element_type as E, type_def_or_ref};
use crate::tables::{TableId, Token, TypeDefRow, TypeRefRow};

/// A constant's value.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Value<'d> {
    /// A `bool`.
    Boolean(bool),
    /// A `char`: a UTF-16 unit.
    Char(u16),
    /// A signed integer.
    Signed(i64),
    /// An unsigned integer.
    Unsigned(u64),
    /// A `float`.
    Single(f32),
    /// A `double`.
    Double(f64),
    /// A string: UTF-16.
    String(&'d [u8]),
    /// `null`.
    Null,
    /// A `decimal`: its magnitude, over ten to the power of its scale.
    Decimal {
        /// Whether it is below zero.
        is_negative: bool,
        /// How many of its digits are after the point: 28 at most.
        scale: u8,
        /// All its digits.
        magnitude: u128,
    },
    /// A `DateTime` (Visual Basic's `#...#`): in ticks of 100 ns since the
    /// year 1.
    DateTime(i64),
    /// Of a type whose values aren't known to this reader: its bytes.
    Other(&'d [u8]),
}

/// What a local constant's signature says.
#[derive(Clone, Debug, PartialEq)]
pub struct Constant<'d> {
    /// The modifiers of its type: whether each is required, and its type.
    pub modifiers: Vec<(bool, Token)>,
    /// Its type, or, of an enumeration's, what that is stored as; none, if it
    /// is [`Self::named`].
    pub primitive: Option<Primitive>,
    /// Its type, if it is an enumeration, or no primitive one.
    pub named: Option<Token>,
    /// Its value.
    pub value: Value<'d>,
}

impl<'d> Constant<'d> {
    /// Decodes a LocalConstant row's signature, in the PDB `md`: `types` is
    /// the assembly's metadata, which says which types are `decimal` and
    /// `DateTime`.
    ///
    /// # Errors
    ///
    /// If it is damaged.
    pub fn parse(
        md: &Metadata<'d>,
        types: Option<&Metadata<'_>>,
        signature: BlobIndex,
    ) -> Result<Self> {
        let what = "local constant's signature";
        let mut c = Cursor::new(md.blob(signature)?);
        let mut modifiers = Vec::new();
        let element = loop {
            match c.u8(what)? {
                e @ (E::CMOD_REQD | E::CMOD_OPT) => {
                    modifiers.push((e == E::CMOD_REQD, type_def_or_ref(&mut c)?));
                }
                e => break e,
            }
        };
        let mut constant = Self {
            modifiers,
            primitive: None,
            named: None,
            value: Value::Null,
        };
        match element {
            E::CLASS | E::VALUETYPE => {
                let token = type_def_or_ref(&mut c)?;
                constant.named = Some(token);
                constant.value = if c.is_empty() {
                    Value::Null
                } else {
                    named_value(types, token, &mut c)?
                };
            }
            E::OBJECT => constant.primitive = Some(Primitive::Object),
            e => {
                let known = Primitive::from_element_type(e);
                let known = known.ok_or_else(|| c.error(ErrorKind::Malformed, what))?;
                constant.primitive = Some(known);
                constant.value = primitive_value(known, &mut c)?;
                // (An enumeration: its type is after its value.)
                if !c.is_empty() {
                    constant.named = Some(type_def_or_ref(&mut c)?);
                }
            }
        }
        match c.is_empty() {
            true => Ok(constant),
            false => Err(c.error(ErrorKind::Malformed, what)),
        }
    }

    /// Its type, as IL spells it, in an assembly with the metadata `types`
    /// (tokens, without that).
    pub fn type_name(&self, types: Option<&Metadata<'_>>) -> String {
        let name_of = |token| super::type_name(types, token);
        let mut name = match (self.named, self.primitive) {
            (Some(token), _) => name_of(token),
            (None, Some(p)) => p.il_name().to_owned(),
            (None, None) => String::new(),
        };
        for &(is_required, token) in &self.modifiers {
            name += if is_required { " modreq(" } else { " modopt(" };
            name += &name_of(token);
            name.push(')');
        }
        name
    }
}

/// The value of a constant of a primitive type.
fn primitive_value<'d>(of: Primitive, c: &mut Cursor<'d>) -> Result<Value<'d>> {
    /// What stands for a string that is null: no UTF-16 has one byte.
    const NULL_STRING: [u8; 1] = [0xFF];
    let what = "local constant's value";
    Ok(match of {
        Primitive::Boolean => Value::Boolean(c.u8(what)? != 0),
        Primitive::Char => Value::Char(c.u16(what)?),
        Primitive::I1 => Value::Signed(i64::from(i8::from_le_bytes(c.array(what)?))),
        Primitive::I2 => Value::Signed(i64::from(i16::from_le_bytes(c.array(what)?))),
        Primitive::I4 => Value::Signed(i64::from(i32::from_le_bytes(c.array(what)?))),
        Primitive::I8 => Value::Signed(i64::from_le_bytes(c.array(what)?)),
        Primitive::U1 => Value::Unsigned(u64::from(c.u8(what)?)),
        Primitive::U2 => Value::Unsigned(u64::from(c.u16(what)?)),
        Primitive::U4 => Value::Unsigned(u64::from(c.u32(what)?)),
        Primitive::U8 => Value::Unsigned(c.u64(what)?),
        Primitive::R4 => Value::Single(f32::from_le_bytes(c.array(what)?)),
        Primitive::R8 => Value::Double(f64::from_le_bytes(c.array(what)?)),
        Primitive::String => match c.bytes(c.remaining(), what)? {
            text if text == NULL_STRING => Value::Null,
            text if text.len() % 2 == 0 => Value::String(text),
            _ => return Err(c.error(ErrorKind::Malformed, what)),
        },
        _ => return Err(c.error(ErrorKind::Malformed, what)),
    })
}

/// The value of a constant of the type `token`: only `decimal` and
/// `DateTime` have any that a compiler writes.
fn named_value<'d>(
    types: Option<&Metadata<'_>>,
    token: Token,
    c: &mut Cursor<'d>,
) -> Result<Value<'d>> {
    const NEGATIVE: u8 = 0x80;
    let what = "local constant's value";
    let named = types.and_then(|types| namespace_and_name(types, token));
    let is = |name: &str| {
        let system =
            |(namespace, n): &(Cow<'_, str>, Cow<'_, str>)| namespace == "System" && n == name;
        named.as_ref().is_some_and(system)
    };
    Ok(if is("Decimal") {
        let first = c.u8(what)?;
        let mut magnitude = 0;
        for shift in [0, 32, 64] {
            magnitude |= u128::from(c.u32(what)?) << shift;
        }
        Value::Decimal {
            is_negative: first & NEGATIVE != 0,
            scale: first & !NEGATIVE,
            magnitude,
        }
    } else if is("DateTime") {
        Value::DateTime(i64::from_le_bytes(c.array(what)?))
    } else {
        Value::Other(c.bytes(c.remaining(), what)?)
    })
}

/// The namespace and name of type `token`: none of a specification.
fn namespace_and_name<'d>(md: &Metadata<'d>, token: Token) -> Option<(Cow<'d, str>, Cow<'d, str>)> {
    let (namespace, name) = match token.table()? {
        TableId::TypeDef => {
            let row: TypeDefRow = md.row(token.rid())?;
            (row.type_namespace, row.type_name)
        }
        TableId::TypeRef => {
            let row: TypeRefRow = md.row(token.rid())?;
            (row.type_namespace, row.type_name)
        }
        _ => return None,
    };
    Some((md.string(namespace), md.string(name)))
}

impl std::fmt::Display for Value<'_> {
    /// As C# would write it, near enough.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::Boolean(b) => write!(f, "{b}"),
            Self::Char(unit) => match char::from_u32(unit.into()) {
                Some('\'') => f.write_str(r"'\''"),
                Some('"') => f.write_str("'\"'"),
                _ => {
                    let quoted = quote_utf16([unit]);
                    write!(f, "'{}'", &quoted[1..quoted.len() - 1])
                }
            },
            Self::Signed(n) => write!(f, "{n}"),
            Self::Unsigned(n) => write!(f, "{n}"),
            Self::Single(n) => write!(f, "{n}"),
            Self::Double(n) => write!(f, "{n}"),
            Self::String(text) => {
                let units = text.as_chunks::<2>().0.iter();
                f.write_str(&quote_utf16(units.map(|&u| u16::from_le_bytes(u))))
            }
            Self::Null => f.write_str("null"),
            Self::Decimal {
                is_negative,
                scale,
                magnitude,
            } => {
                let scale = usize::from(scale);
                let digits = format!("{magnitude:0>width$}", width = scale + 1);
                let (whole, part) = digits.split_at(digits.len() - scale);
                let sign = if is_negative { "-" } else { "" };
                let point = if part.is_empty() { "" } else { "." };
                write!(f, "{sign}{whole}{point}{part}")
            }
            Self::DateTime(ticks) => write!(f, "{ticks} ticks"),
            Self::Other(bytes) => {
                f.write_str("0x")?;
                bytes.iter().try_for_each(|b| write!(f, "{b:02x}"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::MetadataBuilder;

    fn parsed(blob: &[u8]) -> Result<String> {
        let mut b = MetadataBuilder::new();
        let at = b.blob(blob);
        let data = b.build();
        let md = Metadata::parse(&data).unwrap();
        Constant::parse(&md, None, BlobIndex(at)).map(|c| c.value.to_string())
    }

    #[test]
    fn values() {
        let cases: [(&[u8], &str); 9] = [
            (&[E::BOOLEAN, 1], "true"),
            (&[E::CHAR, 0x27, 0], r"'\''"),
            (&[E::CHAR, 0x41, 0], "'A'"),
            (&[E::I1, 0xFB], "-5"),
            (&[E::U2, 0x60, 0xEA], "60000"),
            (&[E::STRING, 0xFF], "null"),
            (&[E::STRING, 0x41, 0, 0, 0xD8], r#""A\ud800""#),
            (&[E::OBJECT], "null"),
            (&[E::CMOD_OPT, 5, E::U1, 200, 5], "200"),
        ];
        for (blob, text) in cases {
            assert_eq!(parsed(blob).unwrap(), text);
        }
    }

    #[test]
    fn damaged() {
        let blobs: [&[u8]; 6] = [
            &[E::I4, 1, 2],
            &[E::STRING, 1, 2, 3],
            &[E::VOID],
            &[E::I1, 1, 3],
            &[E::OBJECT, 1],
            &[E::PTR, 1],
        ];
        for blob in blobs {
            assert!(parsed(blob).is_err(), "{blob:?}");
        }
        assert!(parsed(&[]).is_err());
    }

    #[test]
    fn a_decimal_s_digits() {
        let decimal = |is_negative, scale, magnitude| {
            let value = Value::Decimal {
                is_negative,
                scale,
                magnitude,
            };
            value.to_string()
        };
        assert_eq!(decimal(true, 3, 12_345_678), "-12345.678");
        assert_eq!(decimal(false, 3, 5), "0.005");
        assert_eq!(decimal(false, 0, 5), "5");
        // (More than a decimal can have: no file of a compiler's.)
        assert_eq!(decimal(false, 127, 5).len(), 129);
    }
}
