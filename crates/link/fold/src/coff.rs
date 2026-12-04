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
