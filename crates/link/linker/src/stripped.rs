//! `/PDBSTRIPPED`: a second PDB, without private symbols, made from the
//! first once that is written ([`turbonop_pdb_write::strip`]).

use crate::config::{Config, StrippedPdb};
use crate::diagnostic::{Code, Diagnostic};
use std::path::{Path, PathBuf};
use turbonop_pdb::msf::DEFAULT_BLOCK_SIZE;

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
/// asks for one: its path, if so.
pub fn write(config: &Config, pdb: &Path) -> Result<Option<PathBuf>, Diagnostic> {
    let Some(stripped) = path(config, pdb) else {
        return Ok(None);
    };
    if is_same_file(pdb, &stripped) {
        return Err(Diagnostic::error(
            Code::PDB_IN_USE,
            "can't open the PDB: another program has it open",
        )
        .about_as_given(&crate::paths::full_path(pdb)));
    }
    // (Something else of that name isn't written over, as link.exe.)
    if !crate::output::may_write_over(&stripped) {
        return Err(crate::output::cannot_write_pdb(&stripped));
    }
    let map =
        turbonop_mmap::Mmap::open(pdb).map_err(|_| crate::output::cannot_write_pdb(&stripped))?;
    let full =
        turbonop_pdb::Pdb::parse(&map).map_err(|_| crate::output::cannot_write_pdb(&stripped))?;
    // (In link.exe's blocks, 4096 bytes whatever /PDBPAGESIZE says; in
    // those /PDBPAGESIZE says if it is too large for them.)
    let block_sizes = [DEFAULT_BLOCK_SIZE, config.pdb_page_size];
    let mut written = turbonop_pdb_write::strip::strip(&full, &block_sizes)
        .map_err(|_| crate::output::cannot_write_pdb(&stripped))?;
    let len = written.len();
    crate::output::write_by(&stripped, len, &mut |views| written.write_into(views))
        .map_err(|_| crate::output::cannot_write_pdb(&stripped))?;
    Ok(Some(stripped))
}

/// Whether two paths, of which the first is a file's, name the same file.
fn is_same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}
