//! What binaries and their debug information hold, as text, in the layouts
//! of the tools people know:
//!
//! - [`image`]: PE images and COFF objects as `dumpbin` shows them, and
//!   ELF, Mach-O, and WebAssembly files as `llvm-readobj` does.
//! - [`dwarf`]: DWARF, as `llvm-dwarfdump` shows it.
//! - [`pdb`], for PDBs.
//! - [`dotnet`]: .NET assemblies' metadata, IL, resources, and native code;
//!   and portable PDBs.
//! - [`ltcg`]: Visual C++ link-time code generation (`/GL`) objects.
//!
//! Each writes to any [`std::io::Write`] as it goes, and leaves what is to
//! be said beside the dump to its caller.

#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

pub mod dotnet;
pub mod dwarf;
mod error;
pub mod image;
pub mod ltcg;
pub mod pdb;
mod symbols;
pub mod time;

pub use error::Error;
