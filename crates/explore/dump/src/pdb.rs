//! A PDB's contents, as text.

mod describe;
mod dia;
mod parts;
mod sizes;

use std::io::{self, Write};
use std::path::Path;

use turbonop_pdb::Pdb;

use crate::Error;

pub(crate) use describe::describe_type;

/// What to show.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// The header, GUID and age, and stream counts.
    pub summary: bool,
    /// The stream directory.
    pub streams: bool,
    /// Where the file's bytes go: each stream by its role.
    pub sizes: bool,
    /// Modules, and their source files.
    pub modules: bool,
    /// Section contributions.
    pub contribs: bool,
    /// Public symbols, by address.
    pub publics: bool,
    /// Global symbols.
    pub globals: bool,
    /// Each module's symbols.
    pub symbols: bool,
    /// Each module's line numbers.
    pub lines: bool,
    /// Type records (TPI).
    pub types: bool,
    /// Id records (IPI).
    pub ids: bool,
    /// The linker's recorded environment.
    pub linker: bool,
    /// Names to look up: globals, publics, and types.
    pub find: Vec<String>,
    /// Places (`section:offset`) to look up: the public symbol and the
    /// source line there.
    pub addr: Vec<(u16, u32)>,
    /// The same, by address relative to the image (RVAs).
    pub lookup: Vec<u32>,
    /// Everything, in the line format of tools/diadump instead (for
    /// comparison tests).
    pub dia: bool,
}

impl Options {
    /// Everything but the lookups.
    pub fn all() -> Self {
        Self {
            summary: true,
            streams: true,
            sizes: true,
            modules: true,
            contribs: true,
            publics: true,
            globals: true,
            symbols: true,
            lines: true,
            types: true,
            ids: true,
            linker: true,
            ..Self::default()
        }
    }

    /// Whether nothing is asked for.
    pub fn is_empty(&self) -> bool {
        !(self.summary
            || self.streams
            || self.sizes
            || self.modules
            || self.contribs
            || self.publics
            || self.globals
            || self.symbols
            || self.lines
            || self.types
            || self.ids
            || self.linker
            || self.dia)
            && self.find.is_empty()
            && self.addr.is_empty()
            && self.lookup.is_empty()
    }
}

/// Dumps to `out` what `options` ask for of the PDB at `path`, or (`path`
/// an image) of the image's PDB: `debug`, or the one found for it. The
/// outer result is an output error; the inner one, what is wrong with the
/// file.
///
/// # Errors
///
/// `out`'s (and a damaged stream's, as an error of its reading).
pub fn dump(
    out: &mut dyn Write,
    path: &Path,
    debug: Option<&Path>,
    options: &Options,
    slice: turbonop_macho::SliceChoice,
) -> io::Result<Result<(), Error>> {
    let map = match pdb_of(path, debug, slice) {
        Ok(m) => m,
        Err(e) => return Ok(Err(e)),
    };
    let pdb = match Pdb::parse(&map) {
        Ok(p) => p,
        Err(e) => return Ok(Err(Error::damaged(&path.display().to_string())(e))),
    };
    if options.dia {
        return dia::dia_format(out, &pdb).map(Ok);
    }
    // The lookups' addresses, by the image's sections (as the PDB has them).
    let mut options = options.clone();
    if !options.lookup.is_empty() {
        let sections = pdb.sections().unwrap_or_default();
        for rva in std::mem::take(&mut options.lookup) {
            let at = sections
                .iter()
                .position(|(va, size, _)| rva >= *va && rva - va < (*size).max(1));
            let Some(i) = at else {
                return Ok(Err(Error::NoSection {
                    file: path.display().to_string(),
                    address: rva,
                }));
            };
            options.addr.push((
                u16::try_from(i + 1).unwrap_or(u16::MAX),
                rva - sections[i].0,
            ));
        }
    }
    parts::dump_parts(out, &pdb, &options)?;
    if options.linker {
        linker(out, &map, slice)?;
    }
    Ok(Ok(()))
}

/// The linker's environment block (`S_ENVBLOCK` in `* Linker *`).
fn linker(out: &mut dyn Write, data: &[u8], slice: turbonop_macho::SliceChoice) -> io::Result<()> {
    let info = turbonop_debuginfo::DebugInfo::parse_with(data, slice)
        .and_then(|d| d.linker_info())
        .map_err(io::Error::other)?
        .unwrap_or_default();
    writeln!(out, "Linker")?;
    if info.minimal {
        writeln!(out, "  minimal (/DEBUG:FASTLINK) PDB")?;
    }
    if info.environment.is_empty() {
        writeln!(out, "  (no environment recorded)")?;
    }
    for (key, value) in &info.environment {
        writeln!(out, "  {key:<4} {value}")?;
    }
    writeln!(out)
}

fn s(b: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(b)
}

fn err(e: turbonop_core::Error) -> io::Error {
    io::Error::other(e.to_string())
}

/// The PDB at `path`, or (an image) the one `debug` names or that is found
/// for it.
fn pdb_of(
    path: &Path,
    debug: Option<&Path>,
    slice: turbonop_macho::SliceChoice,
) -> Result<turbonop_mmap::Mmap, Error> {
    let show = |p: &Path| p.display().to_string();
    let map = turbonop_member::open(path).map_err(turbonop_program::Error::io(path))?;
    if debug.is_none() && Pdb::parse(&map).is_ok() {
        return Ok(map);
    }
    if turbonop_clr::pdb::is_metadata_file(&map) {
        return Err(Error::PortablePdb { file: show(path) });
    }
    let image =
        turbonop_image::AnyImage::parse_with(&map, slice).map_err(|error| Error::NotAPdb {
            file: show(path),
            error,
        })?;
    let (found, pdb) = turbonop_program::find_debug(path, &image, debug, slice)?;
    if turbonop_clr::pdb::is_metadata_file(&pdb) {
        return Err(Error::PortablePdb { file: show(&found) });
    }
    if Pdb::parse(&pdb).is_err() {
        return Err(Error::DebugNotAPdb {
            file: show(path),
            debug: show(&found),
        });
    }
    Ok(pdb)
}
