//! What Android's packages hold besides code: compiled XML, the resource
//! table, and signatures.
//!
//! - [`xml`]: XML as `aapt2` compiles it into an APK (its manifest,
//!   layouts, drawables): elements, attributes with their resource ids and
//!   typed values, namespaces, text; [`proto`] reads the same out of the
//!   protocol buffers an Android App Bundle has instead. Both are an
//!   [`xml::Document`], which writes itself as `aapt2` dumps it, or as XML
//!   again.
//! - [`table`]: `resources.arsc`: packages, types, configurations
//!   ([`config`]), and every resource's values ([`value`]), also in the
//!   compact and sparse encodings; what a reference comes to by default.
//!   [`proto_table`] lists the values of a bundle's, `resources.pb`.
//!   An Android library's manifest is XML as it is written
//!   ([`Document::parse_text`]).
//! - [`names`]: what resources and the values of attributes are called:
//!   Android's own, and a package's.
//! - [`manifest`]: what an application says of itself, out of its manifest:
//!   its package, version, SDK levels, permissions, and how its native
//!   libraries are installed.
//! - [`signing`]: the APK signing block: which signature schemes an APK has,
//!   and each signer's digests, certificates, and signatures.
//!
//! Everything is read from the borrowed bytes and every read is checked:
//! damaged input gives errors, never a panic.
//!
//! # Evidence
//!
//! Written from the structures AOSP publishes (`ResourceTypes.h`,
//! `Resources.proto`, and the documents of the signature schemes). Leaves
//! out: a bundle's `BundleConfig.pb`, the table's
//! overlayable policies, and v4 signatures (which are in a file of their
//! own).
//!
//! Its oracles, and how they're checked:
//!
//! - `aapt2` (build-tools 37): `tests/it/oracle.rs` (CI) writes the
//!   compiled XML and the resource table of testdata/android's APK (built by
//!   tools/android/build.py) as `aapt2 dump xmltree` and `aapt2 dump
//!   resources` do, line for line; and compares the manifest's facts with
//!   `aapt2 dump badging`'s.
//!   The values in a line each ([`Table::listed`]) are compared with the same
//!   text, and what each byte is for ([`Table::spans`]) with the sizes `aapt2
//!   dump chunks` gives. (Of a bundle's, [`proto_table::spans`], the sizes are
//!   compared with those of the fields as a few lines of Python find them.) XML written again ([`Document::to_xml`]) has no
//!   oracle: it is compared with the sources tools/android builds from, by
//!   eye, and a few lines of it in hexcavator's tests.
//!   Once by hand too, of the resource table of Android 16's platform
//!   (291,700 lines) and a sample of its compiled XML: the same.
//! - The names of Android's own resources, flags, and enumerations are those
//!   that `aapt2 dump resources` gives of an SDK's platform (37): the table is
//!   made of its text, by tools/android/platform_names.py. Only the public
//!   ones, whose ids never change, are there.
//! - `apksigner`: the same, for the schemes and the certificates' digests.
//! - A bundle's table: `tests/it/oracle.rs` compares the bundle's with that of
//!   the APK of the same sources, and every qualifier with those of the table
//!   that `aapt2 convert` made it of. (The messages' fields are written from
//!   memory of `Resources.proto` and `Configuration.proto`; what these two
//!   tables don't have isn't checked.)
//! - What `aapt2` doesn't write by default (sparse and compact entries,
//!   every value type, every qualifier): built in the tests a byte at a
//!   time.
//! - Damage: `tests/it/hostile.rs` (CI), and the `android` fuzz target.

#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

mod chunk;
pub mod config;
pub mod manifest;
pub mod names;
pub mod proto;
pub mod proto_table;
pub mod signing;
mod source;
pub mod strings;
pub mod table;
mod text;
pub mod value;
mod written;
pub mod xml;

pub use manifest::Manifest;
pub use names::Names;
pub use strings::StringPool;
pub use table::Table;
pub use value::Value;
pub use xml::Document;
