//! The other half of an assembly and its portable PDB: each has names or
//! lines that the other lacks.

use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::Path;

use turbonop_clr::Metadata;
use turbonop_mmap::Mmap;
use turbonop_pe_image::{CodeView, ImageFile};

use super::{MORE, Options};

/// The file `name` beside the one at `path`, if that is only a name.
pub(super) fn open(path: &str, name: &str) -> Option<Mmap> {
    // (Only beside it, whatever its name is.)
    let is_name = Path::new(name).file_name() == Some(OsStr::new(name));
    let directory = Path::new(path).parent().filter(|_| is_name)?;
    Mmap::open_named(directory.join(name)).ok()
}

/// Whether `pe` says that `pdb` is its PDB.
fn is_of(pdb: &Metadata<'_>, pe: &ImageFile<'_>) -> bool {
    let id = pdb.pdb().and_then(|stream| stream.id.first_chunk::<16>());
    let mut records = pe.debug_entries().filter_map(|e| e.codeview());
    records.any(|record| matches!(record, CodeView::Rsds { guid, .. } if Some(&guid) == id))
}

/// The assembly that the PDB `pdb`, at `path`, is of, if it is beside it.
pub(super) fn assembly(path: &str, pdb: &Metadata<'_>) -> Option<Mmap> {
    let name = Path::new(path).file_stem()?.to_str()?;
    [".dll", ".exe"].iter().find_map(|extension| {
        let file = open(path, &format!("{name}{extension}"))?;
        let its = ImageFile::parse(&file).is_ok_and(|pe| is_of(pdb, &pe));
        its.then_some(file)
    })
}

/// Dumps the PDB of the assembly `pe`, at `path`, whose metadata is `types`:
/// the one in it, or the one beside it.
pub(super) fn dump_pdb(
    out: &mut dyn Write,
    options: &Options,
    path: &str,
    pe: &ImageFile<'_>,
    types: &Metadata<'_>,
) -> io::Result<()> {
    let embedded = turbonop_debuginfo::clr_backend::embedded_pdb(pe);
    let beside = || {
        let recorded = pe.debug_entries().find_map(|e| match e.codeview()? {
            CodeView::Rsds { path, .. } => Some(String::from_utf8_lossy(path).into_owned()),
            _ => None,
        })?;
        let name = recorded.rsplit(['\\', '/']).next()?;
        open(path, name)
    };
    let file;
    let (data, place) = match &embedded {
        Some(data) => (&data[..], "embedded in it"),
        None => match beside() {
            Some(found) => {
                file = found;
                (&file[..], "beside it")
            }
            None => return writeln!(out, "{MORE}no PDB is embedded in it, or beside it"),
        },
    };
    let pdb = match Metadata::parse(data) {
        Ok(pdb) => pdb,
        Err(_) => {
            return writeln!(out, "{MORE}the PDB {place} is no portable one");
        }
    };
    if embedded.is_none() && !is_of(&pdb, pe) {
        return writeln!(out, "{MORE}the PDB {place} is of another build");
    }
    writeln!(out, "{MORE}the PDB {place}:")?;
    if options.headers {
        out.write_all(super::streams(&pdb).as_bytes())?;
    }
    super::tables::dump(out, options, None, &pdb, Some(types))
}
