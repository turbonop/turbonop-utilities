//! The classes a program's debug information defines, found by name.

use std::path::Path;
use std::sync::Arc;

use turbonop_debuginfo::{Class, DebugInfo, TypeRef};
use turbonop_hash::Map as HashMap;
use turbonop_macho::SliceChoice;
use turbonop_program_model::members::normalize;

use crate::cache;

/// The classes some debug information defines, each with its bases and its
/// methods.
#[derive(Debug, Default)]
pub struct Classes {
    all: Vec<Class>,
    by_name: HashMap<String, u32>,
    by_type: HashMap<TypeRef, u32>,
}

impl Classes {
    /// `all`, to be found by name. (Of several of one name, the last.)
    pub fn new(all: Vec<Class>) -> Self {
        let names = turbonop_par::map(&all, 1024, |c| normalize(c.recorded_name()));
        let by_name = names.into_iter().zip(0..).collect();
        let by_type = all.iter().map(|c| c.ty).zip(0..).collect();
        Self {
            all,
            by_name,
            by_type,
        }
    }

    /// Them all.
    pub fn all(&self) -> &[Class] {
        &self.all
    }

    /// The one named `name`, as symbols spell it (see [`normalize`]).
    pub fn named(&self, name: &str) -> Option<&Class> {
        self.all.get(*self.by_name.get(&normalize(name))? as usize)
    }

    /// The one that is type `ty`.
    pub fn of_type(&self, ty: TypeRef) -> Option<&Class> {
        self.all.get(*self.by_type.get(&ty)? as usize)
    }
}

/// The classes that `debug`, of `files` (an image, then its debug files),
/// defines: kept (see [`cache`]), or read.
///
/// # Errors
///
/// If the debug information is damaged.
pub fn classes(
    debug: &DebugInfo<'_>,
    files: &[&Path],
    slice: SliceChoice,
) -> Result<Arc<Classes>, turbonop_core::Error> {
    cache::remember(files, slice, "classes", || {
        debug.classes().map(Classes::new)
    })
}
