//! Folding a COFF static library's duplicate COMDATs and CodeView types
//! (`lib.exe`'s and `llvm-lib`'s libraries).
//!
//! - [`member`]: what one member holds: its fold units (each COMDAT with
//!   everything that moves with it), its environment, its types hashed
//!   structurally, and the bytes of each by category.
//! - [`analyze`]: what folding would save in a library, under each of
//!   turbonop-lib's modes, without writing anything (`turbonop-lib analyze`).
//! - [`rewrite`]: folding: a library's members rewritten, and the
//!   synthesized members that hold what they shared.

pub mod analyze;
pub mod member;
pub mod rewrite;

use turbonop_coff::raw;

/// A regular COFF file header's size.
const FILE_HEADER_SIZE: u64 = size_of::<raw::FileHeader>() as u64;
/// A big-obj file header's size.
const BIGOBJ_HEADER_SIZE: u64 = size_of::<raw::BigObjHeader>() as u64;
/// A section header's size.
const SECTION_HEADER_SIZE: u64 = size_of::<raw::SectionHeader>() as u64;
/// A relocation record's size.
const RELOCATION_SIZE: u64 = size_of::<raw::Relocation>() as u64;
/// A line-number record's size.
const LINE_NUMBER_SIZE: u64 = size_of::<raw::LineNumber>() as u64;

/// A `.chks64` entry's size: one 8-byte checksum for each section, in
/// section order.
const CHECKSUM_SIZE: usize = 8;

/// What a name adds to a string table that has an entry for each use
/// (MSVC's): nothing for a name that fits a symbol's or section's name
/// field, else the name and its terminator.
fn string_table_bytes(name: &[u8]) -> u64 {
    if name.len() > raw::NAME_SIZE {
        name.len() as u64 + 1
    } else {
        0
    }
}
