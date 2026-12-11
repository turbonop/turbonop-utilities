//! Data with references in it: a jump table in code, a pointer, `.pdata`,
//! a CodeView record. One kind of item of [`Code`](crate::Code), and the
//! contents of a section of data.

use alloc::vec::Vec;

use turbonop_isa::{Encode, EncodeError, Fixup, Label, Reference, Relation, Resolver};

/// Where in data a reference's value goes, and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DataField<F> {
    /// The value, little-endian, in this many bytes (1, 2, 4, or 8).
    Width(u8),
    /// The value less the address just past the field, little-endian, in
    /// this many bytes: a PC-relative datum (`.long sym - .`, less the
    /// field's width).
    Relative(u8),
    /// An instruction set's field ([`Encode::Field`]), written as its
    /// [`patch`](Encode::patch) writes it, the instruction's place the
    /// field's: an instruction kept as data.
    Instruction(F),
}

impl<F> DataField<F> {
    /// The field, of another instruction set's field type.
    pub fn map<G>(self, f: impl FnOnce(F) -> G) -> DataField<G> {
        match self {
            DataField::Width(w) => DataField::Width(w),
            DataField::Relative(w) => DataField::Relative(w),
            DataField::Instruction(field) => DataField::Instruction(f(field)),
        }
    }
}

/// A reference in data: where, in which field, and to what.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DataReference<F> {
    /// The field's first byte, from the data's start.
    pub offset: u32,
    /// The field.
    pub field: DataField<F>,
    /// What it refers to.
    pub reference: Reference,
}

/// Bytes with references in them, and labels bound in them.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Data<F> {
    /// The bytes; a reference's field holds 0 (or what of the
    /// instruction's word isn't the field).
    pub bytes: Vec<u8>,
    /// The references, sorted by offset; their fields don't overlap.
    pub references: Vec<DataReference<F>>,
    /// The labels bound in the bytes, and their offsets, sorted by offset.
    pub labels: Vec<(Label, u32)>,
}

impl<F> Default for Data<F> {
    fn default() -> Self {
        Data {
            bytes: Vec::new(),
            references: Vec::new(),
            labels: Vec::new(),
        }
    }
}

/// A data reference assembling couldn't resolve (or an absolute one,
/// which an image must relocate): where in the section, and what.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DataRelocation<F> {
    /// The field's offset in the section.
    pub offset: u64,
    /// The field.
    pub field: DataField<F>,
    /// What it refers to.
    pub reference: Reference,
}

/// Writes `reference`'s value, if `resolver` gives one, into `field` at
/// `bytes[at..]`, `place` being the field's address: whether it did, and
/// whether it must be relocated all the same (an absolute address).
#[allow(clippy::cast_possible_wrap)] // An address's bits.
pub(crate) fn write<I: Encode, R: Resolver + ?Sized>(
    isa: &I,
    field: DataField<I::Field>,
    reference: &Reference,
    place: u64,
    resolver: &R,
    bytes: &mut [u8],
) -> Result<bool, EncodeError> {
    let Some(value) = resolver.value(reference) else {
        return Ok(false);
    };
    match field {
        DataField::Width(w) => put(bytes, w, value)?,
        DataField::Relative(w) => put(
            bytes,
            w,
            value.wrapping_sub(place.wrapping_add(u64::from(w)) as i64),
        )?,
        DataField::Instruction(f) => {
            let fixup = Fixup {
                offset: 0,
                field: f,
                operand: 0,
                reference: *reference,
            };
            isa.patch(&fixup, place, value, bytes)?;
        }
    }
    Ok(true)
}

/// Whether a field so related must be relocated even when its value is
/// known: an absolute address.
pub(crate) fn absolute<F>(field: DataField<F>, reference: &Reference) -> bool {
    matches!(field, DataField::Width(_)) && reference.relation == Relation::Address
}

/// `value` in `w` bytes, little-endian, at the start of `bytes`: it must
/// fit them, signed or unsigned.
#[allow(clippy::cast_sign_loss)] // Bits.
fn put(bytes: &mut [u8], w: u8, value: i64) -> Result<(), EncodeError> {
    let n = usize::from(w);
    if n == 0 || n > 8 {
        return Err(EncodeError::InvalidOperands);
    }
    let slot = bytes.get_mut(..n).ok_or(EncodeError::Truncated {
        needed: u32::from(w),
    })?;
    if n < 8 {
        let bits = 8 * u32::from(w);
        let high = value >> (bits - 1);
        // (Signed: the bits above the sign are its; unsigned: none.)
        if high != 0 && high != -1 && (value as u64) >> bits != 0 {
            return Err(EncodeError::OutOfRange { operand: 0 });
        }
    }
    slot.copy_from_slice(&value.to_le_bytes()[..n]);
    Ok(())
}
