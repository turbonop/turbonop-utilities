//! `.cil$in`: the variables' initial values. Each variable's initializer
//! is led by tag 0x00 and its id and ends with 0x07; between, its items
//! in order, each led by a tag; 0x0F ends the section. See
//! docs/ltcg-il.md.

use alloc::vec::Vec;
use turbonop_core::Result;

use super::{COMPRESSED_32, Reader};

/// The tags of `.cil$in`'s records.
mod tag {
    /// An initializer's start (its variable's id follows).
    pub const START: u8 = 0x00;
    /// A value: an integer or a floating-point value.
    pub const VALUE: u8 = 0x01;
    /// A symbol's address.
    pub const ADDRESS: u8 = 0x02;
    /// Bytes as they are.
    pub const BYTES: u8 = 0x03;
    /// An initializer's end.
    pub const END: u8 = 0x07;
    /// Zero bytes.
    pub const ZEROS: u8 = 0x08;
    /// The section's end.
    pub const SECTION_END: u8 = 0x0F;
    /// A symbol's address relative to the image's base.
    pub const IMAGE_RELATIVE: u8 = 0x12;
}

/// A value's kinds ([`InitItem::Integer`]'s `kind`).
mod value_kind {
    /// A signed integer.
    pub const SIGNED: u8 = 1;
    /// A floating-point value ([`super::InitItem::Float`]).
    pub const FLOAT: u8 = 5;
}

/// One of an initializer's items.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitItem<'data> {
    /// An integer (tag 0x01): `kind` 1 signed, 2 unsigned, 3 a pointer, 4
    /// (not known), its size in bytes, and its value's bytes: one byte for
    /// a small value (sign-extended for a signed kind), else `size` bytes,
    /// little-endian.
    Integer {
        /// Signed, unsigned, a pointer, or not known.
        kind: u8,
        /// Its size in bytes.
        size: u32,
        /// Its value's bytes.
        raw: &'data [u8],
    },
    /// A floating-point value (tag 0x01, kind 5): its bytes.
    Float {
        /// Its size in bytes.
        size: u32,
        /// Its bytes.
        bytes: &'data [u8],
    },
    /// A symbol's address plus `addend` (tag 0x02), `size` bytes.
    Address {
        /// The symbol's id.
        target: u32,
        /// What is added to its address.
        addend: u32,
        /// The address's size in bytes.
        size: u32,
    },
    /// A symbol's address relative to the image's base (tag 0x12: RTTI's
    /// 32-bit offsets), plus `addend`, `size` bytes.
    ImageRelative {
        /// The symbol's id.
        target: u32,
        /// What is added to its offset.
        addend: u32,
        /// The offset's size in bytes.
        size: u32,
    },
    /// Bytes as they are (tag 0x03: strings, arrays of bytes).
    Bytes(&'data [u8]),
    /// So many zero bytes (tag 0x08: the rest of an aggregate, padding).
    Zeros(u32),
}

impl InitItem<'_> {
    /// How many bytes it fills.
    pub fn size(&self) -> u64 {
        match *self {
            Self::Integer { size, .. }
            | Self::Float { size, .. }
            | Self::Address { size, .. }
            | Self::ImageRelative { size, .. }
            | Self::Zeros(size) => size.into(),
            Self::Bytes(b) => b.len() as u64,
        }
    }

    /// An integer's value, as `size` bytes would hold it (two's
    /// complement), if it fits 64 bits.
    pub fn integer(&self) -> Option<u64> {
        let Self::Integer { kind, size, raw } = *self else {
            return None;
        };
        if size > 8 || raw.len() > 8 || raw.is_empty() {
            return None;
        }
        let negative =
            raw.len() == 1 && kind == value_kind::SIGNED && size > 1 && raw[0] & 0x80 != 0;
        let mut bytes = if negative { [0xFF; 8] } else { [0; 8] };
        bytes[..raw.len()].copy_from_slice(raw);
        let value = u64::from_le_bytes(bytes);
        Some(if size == 8 {
            value
        } else {
            value & ((1u64 << (size * 8)) - 1)
        })
    }
}

/// A variable's initializer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Initializer<'data> {
    /// Where it starts in `.cil$in`.
    pub offset: usize,
    /// Where it ends (past its end tag) in `.cil$in`.
    pub end: usize,
    /// The variable's id (a `.cil$gl` record's, a local static's, or one
    /// with no record: a variable nothing refers to).
    pub id: u32,
    /// Its items, in order.
    pub items: Vec<InitItem<'data>>,
}

impl Initializer<'_> {
    /// How many bytes its items fill (image-relative offsets at their 4
    /// bytes, where the variable's size in the IL counts pointers).
    pub fn size(&self) -> u64 {
        self.items.iter().map(InitItem::size).sum()
    }
}

/// `.cil$in`, read.
#[derive(Clone, Debug)]
pub struct Initializers<'data> {
    /// The initializers, in order.
    pub list: Vec<Initializer<'data>>,
    /// Whether it was walked to its end tag at its end; else where the
    /// first item not understood starts.
    pub walked: core::result::Result<(), usize>,
}

impl Default for Initializers<'_> {
    fn default() -> Self {
        Self {
            list: Vec::new(),
            walked: Ok(()),
        }
    }
}

impl<'data> Initializers<'data> {
    /// Reads `.cil$in` (empty: none), as far as it is understood
    /// ([`Initializers::walked`]).
    pub fn parse(section: &'data [u8]) -> Result<Self> {
        let mut out = Self::default();
        if section.is_empty() {
            return Ok(out);
        }
        let mut reader = Reader::new(section, 0);
        loop {
            let at = reader.position;
            match reader.u8() {
                Some(tag::SECTION_END) if reader.position == section.len() => return Ok(out),
                Some(tag::START) => match initializer(&mut reader, at) {
                    Some(i) => out.list.push(i),
                    None => {
                        out.walked = Err(at);
                        return Ok(out);
                    }
                },
                _ => {
                    out.walked = Err(at);
                    return Ok(out);
                }
            }
        }
    }

    /// The initializer of the variable whose id is `id`.
    pub fn of(&self, id: u32) -> Option<&Initializer<'data>> {
        self.list.iter().find(|initializer| initializer.id == id)
    }
}

/// An initializer, from past its tag (at `offset`).
fn initializer<'d>(reader: &mut Reader<'d>, offset: usize) -> Option<Initializer<'d>> {
    let id = reader.id()?;
    // (Zero where seen.)
    let _unknown = reader.compressed_u32()?;
    let mut items = Vec::new();
    loop {
        let item = match reader.u8()? {
            tag::END => {
                return Some(Initializer {
                    offset,
                    end: reader.position,
                    id,
                    items,
                });
            }
            tag::VALUE => {
                let kind = reader.u8()?;
                let size = reader.compressed_u32()?;
                if kind == value_kind::FLOAT {
                    InitItem::Float {
                        size,
                        bytes: reader.take(size as usize)?,
                    }
                } else {
                    // (A byte-sized value is its byte, whatever it is.)
                    let first = *reader.data.get(reader.position)?;
                    let raw = if size == 1 || first != COMPRESSED_32 {
                        reader.take(1)?
                    } else {
                        reader.position += 1;
                        reader.take(size as usize)?
                    };
                    InitItem::Integer { kind, size, raw }
                }
            }
            item_tag @ (tag::ADDRESS | tag::IMAGE_RELATIVE) => {
                let target = reader.id()?;
                let addend = reader.compressed_u32()?;
                let size = reader.compressed_u32()?;
                if item_tag == tag::ADDRESS {
                    InitItem::Address {
                        target,
                        addend,
                        size,
                    }
                } else {
                    InitItem::ImageRelative {
                        target,
                        addend,
                        size,
                    }
                }
            }
            tag::BYTES => {
                let len = reader.compressed_u16()?;
                InitItem::Bytes(reader.take(len.into())?)
            }
            tag::ZEROS => InitItem::Zeros(reader.compressed_u32()?),
            _ => return None,
        };
        items.push(item);
    }
}
