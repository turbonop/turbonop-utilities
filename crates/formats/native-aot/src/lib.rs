//! What an image that .NET compiled ahead of time (Native AOT) keeps for its
//! runtime, whatever the format of the image.
//!
//! - [`NativeAot::find`] finds the [`Header`] (`__ReadyToRunHeader`) in a PE,
//!   ELF, or Mach-O image, stripped or not: which version of .NET wrote it,
//!   and where its sections are ([`section_name`]).
//! - [`Metadata`]: what is left of the assemblies' metadata, in Native AOT's
//!   own format: every record that has a name, a signature, or an attribute.
//! - [`NativeAot::functions`]: which method each function is, from the table
//!   that stack traces are written with and the one of what reflection can
//!   call.
//! - [`NativeAot::types`]: the [`MethodTable`]s (from the "dehydrated" data
//!   that the runtime writes them from, if the image has them so), and whose
//!   each is.
//!
//! The formats of .NET 8, 9, 10 and 11 are read. Of a later one, or a
//! preview's, only the header is.
//!
//! Everything is read from the borrowed bytes, and every read is checked:
//! damaged input gives errors, never a panic.
//!
//! # Evidence
//!
//! There is no documentation of the formats but .NET's sources
//! (dotnet/runtime, MIT), read at v8.0.20, v9.0.10, v10.0.0, and v11.0.0
//! for the facts: `ReadyToRunHeaderNode`, `ModuleHeaders`, `MetadataBlob`,
//! `NativeFormatReaderGen`, `MethodTable`, `DehydratedDataNode`,
//! `StackTraceMethodMappingNode`, and the tables' nodes.
//!
//! `testdata/clr/aot` (built by `tools/clr/ahead.cmd` with .NET 9's
//! compiler) is compared with what the compiler and the linker said as they
//! built it: see `tests/it`. By the compiler's map (its `--map`, not kept
//! here), its methods' code is of the size that the image's unwind data and
//! this crate's functions give them, all 2,401 to the byte; so are its
//! exception clauses. .NET 10's and 11's formats are read by their
//! sources alone: no image of theirs has been.

#[cfg(test)]
use turbonop_global_alloc as _;

mod header;
mod hydrate;
mod mangled;
mod memory;
pub mod metadata;
mod method_table;
mod names;
mod objects;
mod program;
mod tables;

pub use header::{Header, Runtime, Section, section, section_name};
pub use mangled::mangled_type;
pub use metadata::{Handle, Metadata};
pub use method_table::{Element, MethodTable, flags};
pub use names::{MethodName, TypeIdentity};
pub use objects::FrozenObject;
pub use program::{Assembly, Function, NativeAot, Type};
pub use tables::{Resource, StackTraceMethod};
