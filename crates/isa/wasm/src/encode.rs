//! Encoding: machine instructions back to bytes ([`turbonop_isa::Encode`]).
//!
//! A machine instruction holds its bytes as it encodes; encoding copies
//! them, and writes each held reference's value into its field (at the
//! field's width), or gives it as a fixup, its field 0, when the resolver
//! doesn't know it. An index's reference (`Referent::Function`, ...,
//! [`Relation::Index`](turbonop_isa::Relation::Index)) is its own number:
//! it needs no resolver.

use alloc::boxed::Box;

use turbonop_isa::{
    Encode, EncodeError, Fixup, Lengths, Reference, Resolver, Symbolizer, TypeIndex,
};

use crate::code::{EncodedInstruction, MAX_LENGTH};
use crate::isa::{Context, Wasm};
use crate::machine::{Held, MachineInstruction, Rest, read, signed_width, unsigned_width};

/// Where in a WebAssembly instruction a reference's value goes: a LEB128
/// of `width` bytes (a fixup's offset says where it starts). Each is a
/// field of the relocations of WebAssembly's object files: an index's
/// (`R_WASM_FUNCTION_INDEX_LEB`, `R_WASM_TYPE_INDEX_LEB`,
/// `R_WASM_GLOBAL_INDEX_LEB`, `R_WASM_TABLE_NUMBER_LEB`,
/// `R_WASM_TAG_INDEX_LEB`), an offset's (`R_WASM_MEMORY_ADDR_LEB`,
/// `R_WASM_MEMORY_ADDR_LEB64`), a constant's (`R_WASM_MEMORY_ADDR_SLEB`,
/// `R_WASM_TABLE_INDEX_SLEB`, and their 64-bit forms).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Field {
    /// An unsigned 32-bit LEB128: an index.
    Unsigned32 {
        /// Its bytes (1 to 5).
        width: u8,
    },
    /// An unsigned 64-bit LEB128: a memory access's offset.
    Unsigned64 {
        /// Its bytes (1 to 10).
        width: u8,
    },
    /// A signed 32-bit LEB128: `i32.const`'s.
    Signed32 {
        /// Its bytes (1 to 5).
        width: u8,
    },
    /// A signed 64-bit LEB128: `i64.const`'s.
    Signed64 {
        /// Its bytes (1 to 10).
        width: u8,
    },
}

impl Field {
    /// Its bytes.
    #[inline]
    pub fn width(self) -> u8 {
        match self {
            Field::Unsigned32 { width }
            | Field::Unsigned64 { width }
            | Field::Signed32 { width }
            | Field::Signed64 { width } => width,
        }
    }

    /// The most bytes it may have.
    fn most(self) -> u8 {
        match self {
            Field::Unsigned32 { .. } | Field::Signed32 { .. } => 5,
            Field::Unsigned64 { .. } | Field::Signed64 { .. } => 10,
        }
    }

    /// Its canonical width, a reference's: padded as relocatable objects
    /// pad (5 bytes; `i64.const`'s 10; a memory offset's 5, as a 32-bit
    /// memory's).
    pub(crate) fn padded(self) -> u8 {
        match self {
            Field::Signed64 { .. } => 10,
            _ => 5,
        }
    }

    /// The same, `preferred` bytes wide where it may be, else padded.
    pub(crate) fn with_preferred(self, preferred: u8) -> Field {
        let width = if (1..=self.most()).contains(&preferred) {
            preferred
        } else {
            self.padded()
        };
        match self {
            Field::Unsigned32 { .. } => Field::Unsigned32 { width },
            Field::Unsigned64 { .. } => Field::Unsigned64 { width },
            Field::Signed32 { .. } => Field::Signed32 { width },
            Field::Signed64 { .. } => Field::Signed64 { width },
        }
    }
}

/// Writes `value` into `field` at the start of `bytes`.
fn put(field: Field, value: i64, bytes: &mut [u8], operand: u32) -> Result<(), EncodeError> {
    let width = field.width();
    let out = EncodeError::OutOfRange {
        operand: u8::try_from(operand).unwrap_or(u8::MAX),
    };
    let to = bytes
        .get_mut(..usize::from(width))
        .ok_or(EncodeError::Truncated {
            needed: u32::from(width),
        })?;
    // The value, as the field reads it, and whether it's signed.
    let (v, signed) = match field {
        Field::Unsigned32 { .. } => {
            let v = u32::try_from(value).map_err(|_| out)?;
            (i64::from(v), false)
        }
        Field::Unsigned64 { .. } => (value, false),
        // (An address past 2³¹ wraps, as linkers write it.)
        Field::Signed32 { .. } => {
            let v = i32::try_from(value)
                .or_else(|_| u32::try_from(value).map(u32::cast_signed))
                .map_err(|_| out)?;
            (i64::from(v), true)
        }
        Field::Signed64 { .. } => (value, true),
    };
    let least = if signed {
        signed_width(v)
    } else {
        unsigned_width(v.cast_unsigned())
    };
    if least > width || width > field.most() {
        return Err(out);
    }
    let mut v = v;
    for (i, b) in to.iter_mut().enumerate() {
        #[allow(clippy::cast_possible_truncation)] // Seven bits.
        let low = (v & 0x7F) as u8;
        v = if signed {
            v >> 7
        } else {
            (v.cast_unsigned() >> 7).cast_signed()
        };
        *b = if i + 1 < usize::from(width) {
            low | 0x80
        } else {
            low
        };
    }
    Ok(())
}

impl Encode for Wasm {
    type MachineInstruction = MachineInstruction;
    type Field = Field;

    /// Its operands, each index a reference to it; where `symbols.number`
    /// gives a reference for a number field (an index's, a constant's, a
    /// memory access's offset's: a relocation there), that reference.
    /// (`number`'s place is the field's first byte's.) A long instruction's
    /// bytes (a `br_table`'s) are `cx`'s, from the scan of its function;
    /// with a context not of its code, it holds its head only, and
    /// [`encode`](Encode::encode) refuses it
    /// ([`EncodeError::InvalidOperands`]).
    fn machine_instruction<S: Symbolizer + ?Sized>(
        &self,
        cx: &Context,
        i: &EncodedInstruction,
        place: u64,
        symbols: &S,
    ) -> MachineInstruction {
        let whole = cx.bytes(i, place);
        let bytes = whole.unwrap_or(i.bytes());
        let mut m = MachineInstruction {
            reference: None,
            instruction: *i,
            field: Field::Unsigned32 { width: 0 },
            offset: 0,
            operand: 0,
            rest: None,
        };
        let long = !i.is_whole();
        if long && whole.is_none() {
            // Its head only: it won't encode.
            return m;
        }
        let mut held = alloc::vec::Vec::new();
        let mut k = 0u32;
        read(i.opcode(), bytes, |s| {
            if let Some(n) = s.number {
                let at = place.wrapping_add(u64::from(n.offset));
                if let Some(r) = symbols.number(at, n.value)
                    && !matches!(s.operand, crate::MachineOperand::Reference(own) if own == r)
                    && !matches!(s.operand, crate::MachineOperand::Catch(
                        crate::CatchClause::Catch { tag, .. }
                        | crate::CatchClause::CatchReference { tag, .. }) if tag == r)
                {
                    held.push(Held {
                        reference: r,
                        offset: n.offset,
                        operand: k,
                        field: n.field,
                    });
                }
            }
            k += 1;
        });
        if held.is_empty() && !long {
            return m;
        }
        let mut all: Box<[u8]> = bytes.into();
        for h in &held {
            // (Its field 0: a reference's is resolved as it encodes.)
            let at = h.offset as usize;
            if let Some(to) = all.get_mut(at..) {
                let _ = put(h.field, 0, to, h.operand);
            }
        }
        let mut rest = Rest::default();
        let mut held = held.into_iter();
        if long {
            rest.bytes = all;
        } else {
            m.instruction = EncodedInstruction::new(
                i.opcode(),
                &all,
                u32::try_from(i.len()).unwrap_or(u32::MAX),
            );
            if let Some(first) = held.next() {
                m.reference = Some(first.reference);
                m.field = first.field;
                m.offset = u8::try_from(first.offset).unwrap_or(u8::MAX);
                m.operand = u8::try_from(first.operand).unwrap_or(u8::MAX);
            }
        }
        rest.held = held.collect();
        if long || !rest.held.is_empty() {
            m.rest = Some(Box::new(rest));
        }
        m
    }

    fn encode<R: Resolver + ?Sized, F: FnMut(Fixup<Field>)>(
        &self,
        _: &Context,
        m: &MachineInstruction,
        _place: u64,
        resolver: &R,
        out: &mut [u8],
        mut fixups: F,
    ) -> Result<EncodedInstruction, EncodeError> {
        if !m.instruction.is_whole() && m.rest.is_none() {
            // A long instruction's head, its vector not known.
            return Err(EncodeError::InvalidOperands);
        }
        let bytes = m.bytes();
        let len = m.len();
        let to = out.get_mut(..len).ok_or(EncodeError::Truncated {
            needed: u32::try_from(len).unwrap_or(u32::MAX),
        })?;
        to.copy_from_slice(bytes);
        if m.reference.is_none() && m.rest.as_ref().is_none_or(|r| r.held.is_empty()) {
            return Ok(m.instruction);
        }
        for h in m.held() {
            let value = resolver
                .value(&h.reference)
                .or_else(|| h.reference.own_value());
            let field = to
                .get_mut(h.offset as usize..)
                .ok_or(EncodeError::InvalidOperands)?;
            match value {
                Some(v) => put(h.field, v, field, h.operand)?,
                None => fixups(Fixup {
                    offset: h.offset,
                    field: h.field,
                    operand: u8::try_from(h.operand).unwrap_or(u8::MAX),
                    reference: h.reference,
                }),
            }
        }
        if m.instruction.is_whole() {
            Ok(EncodedInstruction::new(
                m.opcode(),
                to,
                u32::try_from(m.instruction.len()).unwrap_or(u32::MAX),
            ))
        } else {
            // (A long instruction's head holds no reference's field.)
            Ok(m.instruction)
        }
    }

    fn patch(
        &self,
        fixup: &Fixup<Field>,
        _place: u64,
        value: i64,
        bytes: &mut [u8],
    ) -> Result<(), EncodeError> {
        let needed = fixup.offset + u32::from(fixup.field.width());
        let to = bytes
            .get_mut(fixup.offset as usize..)
            .ok_or(EncodeError::Truncated { needed })?;
        put(fixup.field, value, to, u32::from(fixup.operand))
    }

    /// `nop`s.
    fn padding(&self, _: &Context, out: &mut [u8]) -> Result<(), EncodeError> {
        out.fill(0x01);
        Ok(())
    }

    #[inline]
    fn lengths(&self, _: &Context, m: &MachineInstruction) -> Lengths {
        Lengths::exactly(u32::try_from(m.len()).unwrap_or(u32::MAX))
    }
}

// (So the resolver's absence of a type index reads the same: a type's
// reference is its own number.)
const _: Option<i64> = Reference::index(turbonop_isa::Referent::Type(TypeIndex(0))).own_value();
const _: () = assert!(MAX_LENGTH < 256);
