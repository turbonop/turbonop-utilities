//! `/PDBSTRIPPED`: a second PDB, without private symbols, made from the
//! first once that is written ([`turbonop_pdb_write::strip`]).

use crate::config::{Config, StrippedPdb};
use crate::resolve::LinkError;
use std::path::{Path, PathBuf};

/// Where the stripped PDB goes, if there is to be one: where the option
/// says, or beside `pdb` (`x.pdb`'s is `x.stripped.pdb`).
fn path(config: &Config, pdb: &Path) -> Option<PathBuf> {
    match config.pdb_stripped.as_ref()? {
        StrippedPdb::At(path) => Some(path.clone()),
        StrippedPdb::BesidePdb => {
            let mut name = pdb.file_stem().unwrap_or_default().to_os_string();
            name.push(".stripped");
            if let Some(extension) = pdb.extension() {
                name.push(".");
                name.push(extension);
            }
            Some(pdb.with_file_name(name))
        }
    }
}

/// Writes the stripped PDB of `pdb` (written already), if the command line
/// asks for one.
pub fn write(config: &Config, pdb: &Path) -> Result<(), LinkError> {
    let Some(stripped) = path(config, pdb) else {
        return Ok(());
    };
    let cannot = |why: &str| {
        LinkError::error(
            1201,
            format!(
                "error writing to program database '{}': {why}",
                stripped.display()
            ),
        )
    };
    if is_same_file(pdb, &stripped) {
        return Err(LinkError::error(
            1212,
            "error opening program database; file is in use".to_owned(),
        )
        .about_as_given(&crate::pdb::full_path(&pdb.to_string_lossy())));
    }
    // (Something else of that name isn't written over, as link.exe.)
    if stripped.exists() && !is_pdb(&stripped) {
        return Err(cannot("the file there isn't a program database"));
    }
    let map = turbonop_mmap::Mmap::open(pdb).map_err(|e| cannot(&e.to_string()))?;
    let full = turbonop_pdb::Pdb::parse(&map).map_err(|e| cannot(&e.to_string()))?;
    let mut written =
        turbonop_pdb_write::strip::strip(&full, config.pdb_page_size).map_err(|e| cannot(&e))?;
    let len = written.len();
    crate::output::write_by(&stripped, len, &mut |views| written.write_into(views))
        .map_err(|e| cannot(&e.to_string()))
}

/// Whether two paths, of which the first is a file's, name the same file.
fn is_same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Whether the file at `path` is a PDB.
fn is_pdb(path: &Path) -> bool {
    turbonop_mmap::Mmap::open(path).is_ok_and(|map| turbonop_pdb::Pdb::parse(&map).is_ok())
}
