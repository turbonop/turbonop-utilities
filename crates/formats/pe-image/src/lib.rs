//! PE images (`.exe`, `.dll`, `.sys`, `.efi`, ...), read in place.
//!
//! [`ImageFile`] is a borrowed view over an image's bytes: its MZ stub
//! (read by `turbonop-mz`), its file and optional headers, its data
//! directories, and its section table, with RVAs and VAs mapped to file
//! offsets. Parsing reads only those; the tables an image holds are
//! located on demand: imports and delay-load imports ([`imports`]),
//! exports ([`exports`]), base relocations and dynamic relocations
//! ([`relocation`]), the load config (Guard CF, CHPE and ARM64EC metadata,
//! volatile metadata, enclaves: [`load_config`]), exception and unwind
//! data ([`exception`]), C++ EH and SEH handler data ([`eh`], [`eh4`]),
//! TLS ([`tls`]), the debug directory (CodeView, POGO, `/Brepro`), the
//! Rich header, certificates, the CLR header, bound imports, and the
//! overlay ([`extras`]), resources and their contents ([`resources`],
//! [`resource_data`], [`version`]), and API set schemas ([`apiset`]).
//!
//! What images share with COFF objects (the definitions, the section
//! table, the symbol and string tables) is `turbonop-coff`'s
//! ([`ImageFile::coff`]); objects are `turbonop-coff-object`'s. The named
//! values of an image's own header fields are at the top ([`magic`],
//! [`subsystem`], [`dll_characteristics`], [`directory`], [`debug_type`]),
//! as `turbonop-coff`'s definitions are.
//!
//! Its oracles are the vendors' tools: `dumpbin` (MSVC 14.52) on
//! testdata's images, for the headers and tables `hexcavator dump` shows
//! as it does, and SizeBench's test binaries for the Rich and CLR
//! headers. It reads images; it doesn't write them.

#![no_std]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

pub mod apiset;
mod debug;
mod definitions;
pub mod eh;
pub mod eh4;
pub mod exception;
pub mod exports;
pub mod extras;
mod file;
pub mod imports;
pub mod load_config;
pub mod raw;
pub mod relocation;
pub mod resource_data;
pub mod resources;
#[cfg(test)]
mod testutil;
pub mod tls;
pub mod version;

pub use debug::{CodeView, CoffGroup, DebugEntry, Pogo};
pub use definitions::{debug_type, directory, dll_characteristics, magic, subsystem};
pub use file::{ImageFile, OptionalHeader};
pub use load_config::{
    CodeKind, CodeRange, EnclaveConfig, EnclaveImport, GuardEntry, GuardTable, HybridMetadata,
    LoadConfig, VolatileMetadata,
};
