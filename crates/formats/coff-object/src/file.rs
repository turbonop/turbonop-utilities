//! Objects the model doesn't cover, passed through as they are.

use alloc::vec::Vec;

use turbonop_coff::{FileKind, file_kind};
use turbonop_core::Result;

use crate::object::Object;

/// An object file: a COFF object in the model, or anything else (import
/// objects, `/GL` objects, other anonymous objects) kept as its bytes, to
/// be written back as it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum File<'data> {
    /// A COFF object, regular or big-obj.
    Object(Object<'data>),
    /// An object the model doesn't cover.
    Opaque {
        /// What its header says it is: [`FileKind::Import`],
        /// [`FileKind::Ltcg`], or [`FileKind::Anonymous`].
        kind: FileKind,
        /// Its bytes.
        data: &'data [u8],
    },
}

impl<'data> File<'data> {
    /// Reads `data`: a COFF object into the model, or (an import object
    /// or another anonymous object) as it is.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        match file_kind(data) {
            Some(kind @ (FileKind::Import | FileKind::Ltcg | FileKind::Anonymous)) => {
                Ok(File::Opaque { kind, data })
            }
            Some(FileKind::Object | FileKind::BigObj | FileKind::Image) | None => {
                Object::parse(data).map(File::Object)
            }
        }
    }

    /// Appends the file to `out`.
    pub fn write_to(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            File::Object(object) => object.write_to(out),
            File::Opaque { data, .. } => {
                out.extend_from_slice(data);
                Ok(())
            }
        }
    }

    /// The file's bytes.
    pub fn write(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.write_to(&mut out)?;
        Ok(out)
    }
}
