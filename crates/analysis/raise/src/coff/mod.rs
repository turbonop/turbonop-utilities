//! COFF objects: raised into a [`Module`](crate::Module) and lowered back,
//! byte for byte.
//!
//! - [`raise`]: the object read with `turbonop-coff-object`; each
//!   relocation's type looked up in the machine's map
//!   ([`relocation::coff`](crate::relocation::coff)), its addend read from
//!   the bytes and zeroed there; code sections raised as code
//!   ([`crate::code`]), the rest as data with references; each symbol
//!   bound to a label; COMDATs and their associations as groups; and what
//!   isn't interpreted (headers, the layout, the string table, each
//!   symbol's record, each section's header fields) kept.
//! - [`lower`]: each section's code assembled and its fixups made
//!   relocations through the map backwards, its data's references made
//!   relocations, their addends written in; the object rebuilt from the
//!   module and what was kept, and written.

mod lower;
mod raise;

pub use lower::lower;
pub use raise::raise;

use alloc::borrow::Cow;
use alloc::vec::Vec;

use turbonop_coff_object::{LineNumber, Name, Object};

pub use crate::code::KindChoice;

/// What of a COFF object a module doesn't interpret: its headers, its
/// layout, and its string table, as an object with no sections or symbols.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectFormat<'data> {
    /// The object, its sections and symbols taken out.
    pub object: Object<'data>,
    /// How many sections it had.
    pub sections: usize,
    /// How many symbols it had.
    pub symbols: usize,
}

/// What of a COFF section a module doesn't interpret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionFormat<'data> {
    /// Its name, as it was stored.
    pub name: Name<'data>,
    /// `VirtualSize`.
    pub virtual_size: u32,
    /// `VirtualAddress`.
    pub virtual_address: u32,
    /// Its COFF line numbers.
    pub line_numbers: Vec<LineNumber>,
    /// Its bytes as read: its section definition's length and checksum
    /// are recomputed only if they change.
    pub bytes: Cow<'data, [u8]>,
    /// How many relocations it had.
    pub relocations: u32,
    /// Its relocations' order, if they weren't sorted by offset: for each,
    /// its place among them sorted.
    pub relocation_order: Option<Vec<u32>>,
    /// The relocation types its references had where the map would choose
    /// another.
    pub kinds: Vec<KindChoice>,
}

/// What of a COFF symbol a module doesn't interpret: its record as read
/// (its storage class, type, and auxiliary records; its name as stored).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolFormat<'data> {
    /// The record.
    pub record: turbonop_coff_object::Symbol<'data>,
}
