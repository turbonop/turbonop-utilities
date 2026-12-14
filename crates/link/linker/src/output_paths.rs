//! Where a link's outputs go.

use std::path::PathBuf;

use crate::config::Config;
use crate::paths::{InputKind, input_kind};

/// The output's path: `/OUT`, or the name of the first input that isn't a
/// library, with `.exe` (`.dll` for `/DLL`). None if every input is one.
pub fn output_path(c: &Config) -> Option<PathBuf> {
    if let Some(o) = c.found.image.as_ref().or(c.out.as_ref()) {
        return Some(o.clone());
    }
    let first = c
        .inputs
        .iter()
        .find(|p| input_kind(p) != InputKind::Library)?;
    let mut p = PathBuf::from(first);
    p.set_extension(
        if c.subsystem.is_some_and(crate::config::Subsystem::is_efi) {
            "efi"
        } else if c.driver.is_some() {
            "sys"
        } else if c.dll {
            "dll"
        } else {
            "exe"
        },
    );
    p.file_name().map(PathBuf::from)
}

/// Where the export object of the image at `path` goes: beside its import
/// library.
pub(crate) fn export_object_path(
    c: &crate::config::Config,
    path: &std::path::Path,
) -> std::path::PathBuf {
    c.implib.as_deref().unwrap_or(path).with_extension("exp")
}
