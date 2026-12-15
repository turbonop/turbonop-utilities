//! COFF, the format of PE images and of COFF objects: what the two kinds
//! of file share.
//!
//! - Its definitions, once each and complete: the [`Machine`], the
//!   [`file_characteristics`] and [`section_characteristics`] flags, the
//!   [`StorageClass`] of symbols, their [`section_number`]s,
//!   [`ComdatSelection`]s, [`symbol_type`],
//!   [`weak_search`], and the [`relocation`] types of each machine.
//! - Its on-disk structures ([`raw`]): the file header, the big-obj
//!   header, section headers, symbol records, relocations, and line
//!   numbers.
//! - Zero-copy reading of the parts both kinds have ([`Coff`]): the
//!   section table, the [`SymbolTable`] and [`StringTable`], and
//!   relocations.
//! - Which kind of file a file is ([`file_kind`]), from its signatures
//!   alone, for code that takes either an image or an object.
//! - ARM64EC's names ([`arm64ec`]): functions' mangled symbols, as
//!   `lib.exe` and LLVM make them.
//!
//! The readers of the family share one shape (as the other families'
//! do): `parse(data) -> Result<Self>` reads what every query needs and
//! fails on structure it can't read; the section table (and the segments
//! and load commands) is decoded once, at parse, and `sections()` is a
//! slice; `section_by_name` and `section_data` find a section and its
//! bytes; `symbols()` is the file's symbol table, `relocations(section)` a
//! section's relocations; an address maps to its file offset by
//! `address_to_offset` (a PE image's RVA by `rva_to_offset`). A lookup
//! gives `Option` for what is absent; a table read on demand gives the
//! entries before any damage.
//!
//! Images are read by `turbonop-pe-image` (`ImageFile`), objects by
//! `turbonop-coff-object` (`ObjectFile`, and the editable `Object`); both
//! build on this crate.
//!
//! The definitions are the PE format specification's (Microsoft's "PE
//! Format"), with the values `winnt.h` adds; the relocation names are
//! dumpbin's.
//!
//! # Evidence
//!
//! Covers what images and objects share: the definitions, the on-disk
//! structures, and reading the section table, symbols, strings, and
//! relocations. Leaves out: what only images have (`turbonop-pe-image`'s),
//! the object model, import and LTCG objects (`turbonop-coff-object`'s),
//! and typed flag sets (the flags are constants).
//!
//! No oracle test of its own: its readers are checked through the crates
//! above it, whose tests compare with `dumpbin` and the tools that wrote
//! the files (pe-image's and coff-object's tests; hexcavator's
//! `tests/it/snapshot.rs`, `symbols_match_dumpbin_snapshots`, the COFF
//! symbol tables `dumpbin /symbols` recorded beside testdata's fixtures;
//! all CI). Its own tests (CI): `tests/coff.rs` (synthetic objects:
//! sections, symbols, moved and truncated symbol tables, relocations), and
//! the unit tests (the structures' sizes, machines' names and
//! architectures, each relocation name against its constant, `file_kind`,
//! and ARM64EC's manglings, `lib_exe_names` and `llvm_names`). Damage: the
//! `pe`, `coff`, `coff-model`, `object-view`, and `images` fuzz targets,
//! their fixed findings replayed by apps/fuzz's `regressions` test (CI).
//!
//! # Provenance
//!
//! [`arm64ec`]'s LLVM manglings port LLVM 24's `Mangler.cpp` (see the
//! module; Apache License 2.0 with LLVM Exceptions: see LICENSE-LLVM).

#![no_std]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

pub mod arm64ec;
mod coff;
mod definitions;
mod kind;
mod machine;
pub mod raw;
pub mod relocation;
mod symbols;

pub use coff::{Coff, section_name_offset};
pub use definitions::{
    ComdatSelection, StorageClass, file_characteristics, import_names, object_features,
    section_characteristics, section_number, symbol_type, weak_search,
};
pub use kind::{
    ANONYMOUS_SIG1, ANONYMOUS_SIG2, ANONYMOUS_SIGNATURE, BIGOBJ_CLASS_ID, BIGOBJ_VERSION, FileKind,
    LTCG_CLASS_ID, MZ_SIGNATURE, NEW_HEADER_OFFSET_FIELD, PE_SIGNATURE, file_kind,
};
pub use machine::Machine;
pub use symbols::{CoffSymbol, SectionDefinition, StringTable, SymbolTable};
