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
//! data ([`exception`]), C++ EH and SEH handler data ([`eh`], [`eh4`];
//! as values that encode back, [`eh_tables`]),
//! TLS ([`tls`]), the debug directory (CodeView, POGO, `/Brepro`), the
//! Rich header, certificates, the CLR header, bound imports, and the
//! overlay ([`extras`]), resources and their contents ([`resources`],
//! [`resource_data`], [`version`]), and API set schemas ([`apiset`]).
//!
//! [`model::Image`] holds an image as values to edit, and writes it back:
//! byte for byte when nothing changed, or with its sections laid out
//! afresh.
//!
//! What images share with COFF objects (the definitions, the section
//! table, the symbol and string tables) is `turbonop-coff`'s
//! ([`ImageFile::coff`]); objects are `turbonop-coff-object`'s. The named
//! values of an image's own header fields are at the top ([`magic`],
//! [`subsystem`], [`dll_characteristics`], [`directory`], [`debug_type`]),
//! as `turbonop-coff`'s definitions are.
//!
//! # Evidence
//!
//! Covers PE32 and PE32+ images of every machine, read in place, and the
//! tables above; x64 and ARM64 unwind information as values, decoded,
//! edited, and encoded back ([`exception`]); and C++ EH (FH3, FH4) and SEH
//! tables as values, decoded, rebuilt for moved code, and encoded back
//! ([`eh_tables`]). Leaves out: x86's EH tables as values, what an image's
//! bytes mean when it is edited (the model keeps them as they are), objects (`turbonop-coff-object`'s), PDBs
//! (turbonop-pdb's), .NET metadata past the CLR header (turbonop-clr's),
//! verifying signatures (turbonop-signature's), and typed kinds where the
//! set is open (base relocation and debug directory types are numbers).
//!
//! Its oracles, and how they're checked:
//!
//! - `dumpbin` (MSVC 14.52): hexcavator's `tests/it/snapshot.rs` (CI)
//!   checks `hexcavator dump` of testdata's images, read with this crate,
//!   against committed `dumpbin` output: headers, exports, imports, load
//!   config, base relocations, and unwind information
//!   (`dump_matches_dumpbin_snapshot`,
//!   `unwind_with_pdb_matches_dumpbin_snapshot`,
//!   `arm32_unwind_matches_dumpbin_snapshot`), and symbol tables
//!   (`symbols_match_dumpbin_snapshots`).
//! - SizeBench's test binaries (MSVC- and lld-linked) and a managed DLL:
//!   `tests/extras.rs` (CI) checks their Rich headers' checksums
//!   (`rich_headers_check_out`), the CLR header against `dumpbin
//!   /clrheader` (`a_managed_images_clr_header`), overlays and bound
//!   imports (`overlays_and_bound_imports`).
//! - `rc.exe`'s resources: hexcavator's `tests/it/resources.rs` (CI) lists
//!   tools/resources' program's, one of each kind; the unit tests decode
//!   each kind (string and message tables, dialogs, menus, accelerators,
//!   icons, version information) and API set schemas (versions 2, 4, 6).
//! - Headers and RVA mapping: `tests/image_file.rs` (CI, a synthetic
//!   image).
//! - Unwind information encoded back: `tests/it/unwind_round_trip.rs` (CI)
//!   decodes and encodes every record testdata's images, objects, and
//!   libraries' `.pdata` names, byte for byte
//!   (`testdata_unwind_information_round_trips`); the example
//!   `unwind_round_trip` does the same over any directories, run by hand
//!   over the MSVC and UCRT libraries (875 files of MSVC 14.29 to 14.52
//!   and the 10.0.26100 SDK: 386,601 x64 records, 377,393 ARM64 ones, and
//!   523,497 packed words, all the same);
//!   `tests/it/unwind_encode.rs` (CI)
//!   checks the forms the encoders choose; turbonop-unwind's
//!   `tests/it/unwind_encoding.rs` (CI) that edited information unwinds
//!   as what it replaced, at every instruction.
//! - EH tables encoded back: `tests/it/eh_round_trip.rs` (CI) decodes and
//!   encodes every FH3, FH4, and SEH table testdata's images, objects, and
//!   libraries' `.pdata` reaches, byte for byte, every object relocation
//!   in them at a listed reference (`testdata_eh_tables_round_trip`); the
//!   example `eh_round_trip` does the same over any directories, run by
//!   hand over the MSVC, ATL, and UCRT libraries (239,092 objects: 89,637
//!   FH3, 42,180 FH4, 4,212 scope tables) and System32 (6,483 images:
//!   178,324 FH3, 1,200,099 FH4, 88,676 scope tables), all the same.
//!   `tests/it/eh_encode.rs` (CI) reads built tables back whole;
//!   `tests/it/eh_rebuild.rs` (CI) checks that rebuilt IP-to-state maps
//!   and scope tables give shuffled functions' instructions the states and
//!   scopes they had (and the example, System32's, cut and shuffled).
//! - The editable image ([`model`]): `tests/it/model.rs` (CI) writes
//!   testdata's 85 images back byte for byte, lays out the link.exe and
//!   lld-link ones afresh to the same bytes, lays out every one to an
//!   image that reads back and lays out the same again, grows a section
//!   and reads the sections after it where they moved to, and checks the
//!   header checksums. The example `image_model_round_trip` does the same
//!   over any directories, run by hand over System32, the Windows SDK's
//!   tools, and Visual Studio (26,851 images, 16.1 GB, in 51 s cold): all
//!   written back byte for byte, 26,827 laid out to the same bytes, and
//!   the checksum the header's in 26,817 of 26,821; in the other four the
//!   header is stale (imagehlp's `MapFileAndCheckSum` computes what we
//!   do).
//! - Damage: `damaged_headers_do_not_panic`, `malformed_images` (CI), and
//!   the `pe` (every dump, `size`, `info`, `security`, `signature`, `deps`),
//!   `images` (every table, read directly), `manifest`, `unwind-encode`
//!   (unwind information decoded and encoded back), and `eh-encode`
//!   (EH tables decoded and encoded back, and rebuilt), and `pe-model`
//!   (the editable image written back and laid out) fuzz targets,
//!   their fixed findings replayed by apps/fuzz's `regressions` test (CI).

#![no_std]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

pub mod apiset;
mod debug;
mod definitions;
pub mod eh;
pub mod eh4;
pub mod eh_tables;
pub mod exception;
pub mod exports;
pub mod extras;
mod file;
pub mod fpo;
pub mod imports;
pub mod load_config;
pub mod model;
pub mod raw;
pub mod relocation;
pub mod resource_data;
pub mod resources;
#[cfg(test)]
mod testutil;
pub mod tls;
pub mod version;

pub use debug::{CodeView, CoffGroup, DebugEntry, Pogo};
pub use definitions::{
    debug_type, directory, dll_characteristics, ex_dll_characteristics, magic, subsystem,
};
pub use file::{ImageFile, OptionalHeader, PE_IMAGE};
pub use load_config::{
    CodeKind, CodeRange, EnclaveConfig, EnclaveImport, GuardEntry, GuardTable, HybridMetadata,
    LoadConfig, VolatileMetadata,
};
