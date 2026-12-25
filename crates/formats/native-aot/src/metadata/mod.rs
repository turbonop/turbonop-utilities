//! The metadata that the compiler keeps of a program, in a format of its
//! own (`Internal.Metadata.NativeFormat`): records that refer to each other
//! by their places, starting from the assemblies.
//!
//! It has what reflection and stack traces may ask for, not everything the
//! assemblies had: a type that nothing asks about has a reference to it at
//! most, a method only its name and signature.

use turbonop_clr::r2r::native::{signed, unsigned};
use turbonop_core::{Error, ErrorKind, Result};

use crate::header::Runtime;

/// What the metadata starts with.
const SIGNATURE: [u8; 4] = 0xDEAD_DFFDu32.to_le_bytes();
const SIGNATURE_SIZE: u32 = 4;

/// The kinds of records.
pub mod kind {
    pub const NULL: u8 = 0;
    pub const ARRAY_SIGNATURE: u8 = 0x01;
    pub const BY_REFERENCE_SIGNATURE: u8 = 0x02;
    pub const CONSTANT_BOOLEAN_VALUE: u8 = 0x04;
    pub const CONSTANT_BYTE_VALUE: u8 = 0x06;
    pub const CONSTANT_CHAR_VALUE: u8 = 0x08;
    pub const CONSTANT_DOUBLE_VALUE: u8 = 0x0A;
    pub const CONSTANT_ENUM_VALUE: u8 = 0x0C;
    pub const CONSTANT_INT16_VALUE: u8 = 0x0F;
    pub const CONSTANT_INT32_VALUE: u8 = 0x11;
    pub const CONSTANT_INT64_VALUE: u8 = 0x13;
    pub const CONSTANT_REFERENCE_VALUE: u8 = 0x14;
    pub const CONSTANT_SBYTE_VALUE: u8 = 0x16;
    pub const CONSTANT_SINGLE_VALUE: u8 = 0x18;
    pub const CONSTANT_STRING_ARRAY: u8 = 0x19;
    pub const CONSTANT_STRING_VALUE: u8 = 0x1A;
    pub const CONSTANT_UINT16_VALUE: u8 = 0x1C;
    pub const CONSTANT_UINT32_VALUE: u8 = 0x1E;
    pub const CONSTANT_UINT64_VALUE: u8 = 0x20;
    pub const CUSTOM_ATTRIBUTE: u8 = 0x21;
    pub const EVENT: u8 = 0x22;
    pub const FIELD: u8 = 0x23;
    pub const FIELD_SIGNATURE: u8 = 0x24;
    pub const FUNCTION_POINTER_SIGNATURE: u8 = 0x25;
    pub const GENERIC_PARAMETER: u8 = 0x26;
    pub const MEMBER_REFERENCE: u8 = 0x27;
    pub const METHOD: u8 = 0x28;
    pub const METHOD_INSTANTIATION: u8 = 0x29;
    pub const METHOD_SEMANTICS: u8 = 0x2A;
    pub const METHOD_SIGNATURE: u8 = 0x2B;
    pub const METHOD_TYPE_VARIABLE_SIGNATURE: u8 = 0x2C;
    pub const MODIFIED_TYPE: u8 = 0x2D;
    pub const NAMED_ARGUMENT: u8 = 0x2E;
    pub const NAMESPACE_DEFINITION: u8 = 0x2F;
    pub const NAMESPACE_REFERENCE: u8 = 0x30;
    pub const PARAMETER: u8 = 0x31;
    pub const POINTER_SIGNATURE: u8 = 0x32;
    pub const PROPERTY: u8 = 0x33;
    pub const PROPERTY_SIGNATURE: u8 = 0x34;
    pub const QUALIFIED_FIELD: u8 = 0x35;
    pub const QUALIFIED_METHOD: u8 = 0x36;
    pub const SZ_ARRAY_SIGNATURE: u8 = 0x37;
    pub const SCOPE_DEFINITION: u8 = 0x38;
    pub const SCOPE_REFERENCE: u8 = 0x39;
    pub const TYPE_DEFINITION: u8 = 0x3A;
    pub const TYPE_FORWARDER: u8 = 0x3B;
    pub const TYPE_INSTANTIATION_SIGNATURE: u8 = 0x3C;
    pub const TYPE_REFERENCE: u8 = 0x3D;
    pub const TYPE_SPECIFICATION: u8 = 0x3E;
    pub const TYPE_VARIABLE_SIGNATURE: u8 = 0x3F;
}

/// A reference to a record: its kind (see [`kind`]) and its place.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Handle {
    pub kind: u8,
    pub offset: u32,
}

impl Handle {
    pub const NULL: Self = Self {
        kind: kind::NULL,
        offset: 0,
    };

    pub const fn new(kind: u8, offset: u32) -> Self {
        Self { kind, offset }
    }

    /// Whether it refers to nothing.
    pub fn is_null(self) -> bool {
        self.kind == kind::NULL || self.offset == 0
    }
}

impl std::fmt::Display for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "0x{:02x}:{:06x}", self.kind, self.offset)
    }
}

/// How a version packs a handle in 32 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Packing {
    /// Its kind in 8 bits (.NET 8 and 9).
    Eight,
    /// In 7 (since .NET 10).
    Seven,
}

impl Packing {
    fn bits(self) -> u32 {
        match self {
            Self::Eight => 8,
            Self::Seven => 7,
        }
    }

    /// One of a record's, the kind in its low bits.
    fn encoded(self, value: u32) -> Handle {
        let kind = value & ((1 << self.bits()) - 1);
        Handle::new(kind.to_le_bytes()[0], value >> self.bits())
    }

    /// One written in 32 bits, the kind in its high ones.
    fn token(self, value: u32) -> Handle {
        let bits = 32 - self.bits();
        Handle::new((value >> bits).to_le_bytes()[0], value & ((1 << bits) - 1))
    }
}

/// A program's metadata.
#[derive(Clone, Copy, Debug)]
pub struct Metadata<'d> {
    data: &'d [u8],
    packing: Packing,
}

/// A place in the metadata being read.
struct Reader<'d> {
    data: &'d [u8],
    at: usize,
    packing: Packing,
}

/// What a record holds one of.
trait Field<'d>: Sized {
    fn read(r: &mut Reader<'d>) -> Result<Self>;
}

impl<'d> Reader<'d> {
    fn byte(&mut self) -> Result<u8> {
        let b = self.data.get(self.at).copied().ok_or_else(|| {
            Error::new(
                ErrorKind::Truncated,
                self.at as u64,
                "metadata past its end",
            )
        })?;
        self.at += 1;
        Ok(b)
    }

    fn unsigned(&mut self) -> Result<u32> {
        let (value, at) = unsigned(self.data, self.at)?;
        self.at = at;
        Ok(value)
    }

    fn take(&mut self, len: usize) -> Result<&'d [u8]> {
        let end = self.at.checked_add(len);
        let bytes = end.and_then(|end| self.data.get(self.at..end));
        let bytes = bytes.ok_or_else(|| {
            Error::new(
                ErrorKind::Truncated,
                self.at as u64,
                "metadata past its end",
            )
        })?;
        self.at += len;
        Ok(bytes)
    }

    /// An integer of up to 64 bits: as one of 32, unless its first byte says
    /// that eight more are it.
    fn long(&mut self, is_signed: bool) -> Result<i64> {
        if self.data.get(self.at).is_some_and(|b| b & 0x3F == 0x1F) {
            self.at += 1;
            let bytes = self.take(8)?;
            let bytes = bytes.first_chunk().copied().unwrap_or_default();
            return Ok(i64::from_le_bytes(bytes));
        }
        if is_signed {
            i32::read(self).map(i64::from)
        } else {
            u32::read(self).map(i64::from)
        }
    }
}

impl Field<'_> for u32 {
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        r.unsigned()
    }
}

impl Field<'_> for i32 {
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let (value, at) = signed(r.data, r.at)?;
        r.at = at;
        Ok(value)
    }
}

impl Field<'_> for u8 {
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        r.byte()
    }
}

impl Field<'_> for bool {
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        r.byte().map(|b| b != 0)
    }
}

impl Field<'_> for Handle {
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let value = r.unsigned()?;
        Ok(r.packing.encoded(value))
    }
}

/// A reference to a record whose kind its place implies.
struct Of<const KIND: u8>(Handle);

impl<const KIND: u8> Field<'_> for Of<KIND> {
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let offset = r.unsigned()?;
        let kind = if offset == 0 { kind::NULL } else { KIND };
        Ok(Self(Handle::new(kind, offset)))
    }
}

/// What a record holds a `T` as.
trait Encoded<T>: Sized {
    fn read_as(r: &mut Reader<'_>) -> Result<T>;
}

impl<const KIND: u8> Encoded<Handle> for Of<KIND> {
    fn read_as(r: &mut Reader<'_>) -> Result<Handle> {
        Self::read(r).map(|h| h.0)
    }
}

impl<const KIND: u8> Encoded<Vec<Handle>> for Of<KIND> {
    fn read_as(r: &mut Reader<'_>) -> Result<Vec<Handle>> {
        let list = Vec::<Self>::read(r)?;
        Ok(list.into_iter().map(|h| h.0).collect())
    }
}

/// A list: how many, then each.
impl<'d, T: Field<'d>> Field<'d> for Vec<T> {
    fn read(r: &mut Reader<'d>) -> Result<Self> {
        let count = r.unsigned()? as usize;
        // (Each is a byte at least.)
        if count > r.data.len().saturating_sub(r.at) {
            return Err(Error::new(
                ErrorKind::Malformed,
                r.at as u64,
                "count of a metadata list",
            ));
        }
        (0..count).map(|_| T::read(r)).collect()
    }
}

impl<'d> Field<'d> for &'d [u8] {
    fn read(r: &mut Reader<'d>) -> Result<Self> {
        let count = r.unsigned()? as usize;
        r.take(count)
    }
}

/// A record's type, and how it is read: its fields in order, each as `as`
/// says it is encoded.
macro_rules! records {
    ($($(#[$doc:meta])* $name:ident $(<$life:lifetime>)? = $kind:ident {
        $($(#[$field_doc:meta])* $field:ident: $ty:ty $(as $encoded:ty)?,)*
    })*) => {$(
        $(#[$doc])*
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $name $(<$life>)? {
            $($(#[$field_doc])* pub $field: $ty,)*
        }

        impl<'d> Record<'d> for $name $(<$life>)? {
            const KIND: u8 = kind::$kind;

            #[allow(private_interfaces)]
            fn read(r: &mut Reader<'d>) -> Result<Self> {
                Ok(Self { $($field: records!(@field r, $ty $(as $encoded)?),)* })
            }
        }
    )*};
    (@field $r:ident, $ty:ty as $encoded:ty) => { <$encoded as Encoded<$ty>>::read_as($r)? };
    (@field $r:ident, $ty:ty) => { <$ty>::read($r)? };
}

/// A kind of record.
pub trait Record<'d>: Sized {
    const KIND: u8;

    #[doc(hidden)]
    #[allow(private_interfaces)]
    fn read(r: &mut Reader<'d>) -> Result<Self>;
}

mod records;

pub use records::*;

impl<'d> Metadata<'d> {
    /// The metadata whose bytes are `data`, written by `runtime`'s compiler.
    ///
    /// # Errors
    ///
    /// If it isn't metadata.
    pub fn new(data: &'d [u8], runtime: Runtime) -> Result<Self> {
        if data.first_chunk() != Some(&SIGNATURE) {
            return Err(Error::new(
                ErrorKind::BadMagic,
                0,
                "not Native AOT metadata",
            ));
        }
        let packing = if runtime >= Runtime::Net10 {
            Packing::Seven
        } else {
            Packing::Eight
        };
        Ok(Self { data, packing })
    }

    /// Its bytes.
    pub fn data(&self) -> &'d [u8] {
        self.data
    }

    fn reader(&self, at: u32) -> Reader<'d> {
        Reader {
            data: self.data,
            at: at as usize,
            packing: self.packing,
        }
    }

    /// The assemblies whose types it defines.
    ///
    /// # Errors
    ///
    /// If their list is damaged.
    pub fn scopes(&self) -> Result<Vec<Handle>> {
        let mut r = self.reader(SIGNATURE_SIZE);
        let scopes = Vec::<Of<{ kind::SCOPE_DEFINITION }>>::read(&mut r)?;
        Ok(scopes.into_iter().map(|h| h.0).collect())
    }

    /// The record that `handle` refers to.
    ///
    /// # Errors
    ///
    /// If it is of another kind, or damaged.
    pub fn record<R: Record<'d>>(&self, handle: Handle) -> Result<R> {
        if handle.kind != R::KIND || handle.offset == 0 {
            return Err(Error::new(
                ErrorKind::Malformed,
                u64::from(handle.offset),
                "metadata record of another kind",
            ));
        }
        R::read(&mut self.reader(handle.offset))
    }

    /// The string `handle` refers to: empty for none.
    ///
    /// # Errors
    ///
    /// If it is damaged.
    pub fn text(&self, handle: Handle) -> Result<std::borrow::Cow<'d, str>> {
        if handle.is_null() {
            return Ok(std::borrow::Cow::Borrowed(""));
        }
        if handle.kind != kind::CONSTANT_STRING_VALUE {
            return Err(Error::new(
                ErrorKind::Malformed,
                u64::from(handle.offset),
                "metadata record of another kind",
            ));
        }
        let bytes = <&[u8]>::read(&mut self.reader(handle.offset))?;
        Ok(String::from_utf8_lossy(bytes))
    }

    /// The handles of the list of strings at `offset`.
    ///
    /// # Errors
    ///
    /// If it is damaged.
    pub(crate) fn strings_at(&self, offset: u32) -> Result<Vec<Handle>> {
        Vec::read(&mut self.reader(offset))
    }

    /// The handle that `value` is, as the runtime's own tables have it.
    pub fn token(&self, value: u32) -> Handle {
        self.packing.token(value)
    }

    /// The constant that `handle` refers to, as C# writes it, if it is one
    /// value.
    pub fn constant(&self, handle: Handle) -> Option<String> {
        let mut r = self.reader(handle.offset);
        if handle.is_null() {
            return None;
        }
        Some(match handle.kind {
            kind::CONSTANT_BOOLEAN_VALUE => bool::read(&mut r).ok()?.to_string(),
            kind::CONSTANT_BYTE_VALUE => r.byte().ok()?.to_string(),
            kind::CONSTANT_SBYTE_VALUE => r.byte().ok()?.cast_signed().to_string(),
            kind::CONSTANT_INT16_VALUE | kind::CONSTANT_INT32_VALUE => {
                i32::read(&mut r).ok()?.to_string()
            }
            kind::CONSTANT_CHAR_VALUE
            | kind::CONSTANT_UINT16_VALUE
            | kind::CONSTANT_UINT32_VALUE => u32::read(&mut r).ok()?.to_string(),
            kind::CONSTANT_INT64_VALUE => r.long(true).ok()?.to_string(),
            kind::CONSTANT_UINT64_VALUE => r.long(false).ok()?.cast_unsigned().to_string(),
            kind::CONSTANT_SINGLE_VALUE => {
                f32::from_le_bytes(*r.take(4).ok()?.first_chunk()?).to_string()
            }
            kind::CONSTANT_DOUBLE_VALUE => {
                f64::from_le_bytes(*r.take(8).ok()?.first_chunk()?).to_string()
            }
            kind::CONSTANT_STRING_VALUE => turbonop_clr::names::quote(&self.text(handle).ok()?),
            kind::CONSTANT_REFERENCE_VALUE => "null".into(),
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles() {
        assert_eq!(
            Packing::Eight.encoded(0x1234_563A),
            Handle::new(kind::TYPE_DEFINITION, 0x12_3456)
        );
        assert_eq!(
            Packing::Eight.token(0x3A12_3456),
            Handle::new(kind::TYPE_DEFINITION, 0x12_3456)
        );
        assert_eq!(
            Packing::Seven.encoded((0x12_3456 << 7) | 0x3A),
            Handle::new(kind::TYPE_DEFINITION, 0x12_3456)
        );
        assert_eq!(
            Packing::Seven.token((0x3A << 25) | 0x12_3456),
            Handle::new(kind::TYPE_DEFINITION, 0x12_3456)
        );
    }

    #[test]
    fn damaged() {
        assert!(Metadata::new(b"RTR\0", Runtime::Net9).is_err());
        let mut data = SIGNATURE.to_vec();
        // A list of 127, of which there are none.
        data.push(0xFE);
        let metadata = Metadata::new(&data, Runtime::Net9).unwrap();
        assert!(metadata.scopes().is_err());
        let beyond = Handle::new(kind::SCOPE_DEFINITION, u32::MAX);
        assert!(metadata.record::<ScopeDefinition>(beyond).is_err());
    }
}
