//! COFF: `turbolib verify` for `lib.exe`'s libraries ([`library`]), and
//! `turbolib compare-images` for two PE images and their PDBs ([`image`],
//! [`pdb`]).

pub mod image;
pub mod library;
pub mod pdb;
