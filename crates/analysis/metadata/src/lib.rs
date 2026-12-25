//! What a file is, and what it holds besides its code, of any format:
//!
//! - [`describe`]: its format and architecture, in a phrase;
//! - [`details`]: what it says of itself, a line each;
//! - [`Facts`]: what a program needs to know before it asks more of it;
//! - [`Bytecode`]: what a class file, a DEX file, or an archive of them says
//!   of itself; [`Package`], what an Android package does; and
//!   [`NativeAot`], what a program .NET compiled ahead of time does;
//! - [`resources`]: its resources, notes, and custom sections, decoded.

mod application;
mod bytecode;
mod facts;
mod identify;
mod managed;
mod native_aot;
mod package;
pub mod resources;
mod summary;

pub use application::{Application, ApplicationFile};
pub use bytecode::{ArchiveContents, Bytecode, Class, ClassVersion, DexHeader, JarContents};
pub use facts::{Debug, DebugKind, Facts, Format, Kind};
pub use identify::describe;
pub use managed::{
    Identity, Managed, ManifestResource, MetadataTable, PortablePdb, ReadyToRun, StrongName,
};
pub use native_aot::{NativeAot, NativeAotAssembly};
pub use package::{Abi, DexFile, Package, Signature, SignerCertificate};
pub use summary::{details, details_and_bytecode};

#[cfg(test)]
use turbonop_global_alloc as _;
