//! A program's types, read and put in order once.

use std::path::Path;

use turbonop_debuginfo::DebugInfo;
use turbonop_debuginfo::layout::Layout;
use turbonop_image::AnyImage;
use turbonop_mmap::Mmap;
use turbonop_program::cache;

use super::names;
use super::owned::Code;
use crate::{Error, Session};

/// The layouts of a program's types (most waste first), and what a page
/// of them needs, made once: each one's mangled name, and the order of
/// their names (any case).
pub(super) struct Catalog {
    all: Vec<Layout>,
    pub(super) mangled: Vec<Option<String>>,
    /// Indexes, by name.
    pub(super) by_name: Vec<u32>,
    /// Each one's place among them by name.
    pub(super) rank: Vec<u32>,
}

impl std::ops::Deref for Catalog {
    type Target = [Layout];
    fn deref(&self) -> &[Layout] {
        &self.all
    }
}

impl Catalog {
    fn new(all: Vec<Layout>) -> Self {
        // (On every core.)
        let (mangled, lower): (Vec<Option<String>>, Vec<String>) = turbonop_par::join(
            || turbonop_par::map(&all, 1024, names::mangled),
            || turbonop_par::map(&all, 1024, |l| l.name.to_lowercase()),
        );
        let mut by_name: Vec<u32> = (0..u32::try_from(all.len()).unwrap_or(u32::MAX)).collect();
        turbonop_par::sort_by(&mut by_name, |&a, &b| {
            let (a, b) = (a as usize, b as usize);
            lower[a]
                .cmp(&lower[b])
                .then_with(|| all[a].name.cmp(&all[b].name))
        });
        let mut rank = vec![0u32; all.len()];
        for (r, &i) in by_name.iter().enumerate() {
            rank[i as usize] = u32::try_from(r).unwrap_or(u32::MAX);
        }
        Catalog {
            all,
            mangled,
            by_name,
            rank,
        }
    }

    /// The type `name` names (see [`super::Which::Name`]).
    pub(super) fn find(&self, name: &str) -> Result<&Layout, Error> {
        self.look_for(name)?
            .ok_or_else(|| Error::NotFound(format!("no type named '{name}'")))
    }

    /// [`Catalog::find`]: `None`, if there is no such type (an error, if
    /// there are several).
    pub(super) fn look_for(&self, name: &str) -> Result<Option<&Layout>, Error> {
        let exactly = |name: &str| {
            self.iter()
                .find(|l| l.name == name || l.recorded.as_deref() == Some(name))
        };
        let respelled = || turbonop_demangle::rust::debugger::type_name(name);
        if let Some(l) = exactly(name).or_else(|| exactly(&respelled()?)) {
            return Ok(Some(l));
        }
        let re = regex::Regex::new(name).map_err(|e| {
            Error::Request(format!(
                "'{name}' is no type's name, nor a regular expression: {e}"
            ))
        })?;
        let found: Vec<&Layout> = self
            .iter()
            .filter(|l| {
                re.is_match(&l.name) || l.recorded.as_deref().is_some_and(|n| re.is_match(n))
            })
            .collect();
        match found.as_slice() {
            [one] => Ok(Some(one)),
            [] => Ok(None),
            many => Err(Error::NotFound(format!(
                "'{name}' matches {} types ({}{}); give one exactly",
                many.len(),
                many.iter()
                    .take(5)
                    .map(|l| l.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                if many.len() > 5 { ", ..." } else { "" }
            ))),
        }
    }
}

/// Runs `f` with the debug information of `path` (an image, or a PDB or
/// file with DWARF), the types in it, and the way to what they own.
pub(super) fn with_catalog<R>(
    session: &Session,
    path: &Path,
    debug: Option<&Path>,
    f: impl FnOnce(&DebugInfo<'_>, &Catalog, &Code<'_>) -> Result<R, Error>,
) -> Result<R, Error> {
    session.check()?;
    let data = Mmap::open(path).map_err(|error| turbonop_program::Error::Io {
        path: path.to_path_buf(),
        error,
    })?;
    // An image (but a PDB, or a file of DWARF given as one): its debug
    // information, found.
    let unread = AnyImage::parse_with(&data, session.slice()).err();
    let pdb = turbonop_pdb::check(&data).is_ok();
    if unread.is_none() && (debug.is_some() || !pdb) {
        drop(data);
        let opened = session.open(path, debug)?;
        let debug = opened.debug_info()?;
        let mut files = vec![opened.path(), opened.debug_path()];
        files.extend(opened.split_paths());
        let catalog = catalog_of(session, &debug, &files)?;
        let code = Code::new(Some(&opened), files);
        return f(&debug, &catalog, &code);
    }
    let debug = DebugInfo::parse_with(&data, session.slice()).map_err(|error| {
        turbonop_program::Error::Format {
            path: path.to_path_buf(),
            // (What isn't a PDB either is no image, first of all.)
            error: unread.filter(|_| !pdb).unwrap_or(error),
        }
    })?;
    let catalog = catalog_of(session, &debug, &[path])?;
    f(&debug, &catalog, &Code::new(None, vec![path]))
}

/// The names of `program`'s types that `name` could be (see
/// [`turbonop_program_model::lookup`]).
pub(crate) fn answering(
    session: &Session,
    program: &turbonop_program::Program<'_>,
    name: &str,
) -> Result<Vec<String>, Error> {
    let catalog = catalog_of(session, &program.debug, &program.files())?;
    let mut lookup = turbonop_program_model::lookup::Lookup::new(name);
    for (i, l) in catalog.iter().enumerate() {
        for spelled in [Some(l.name.as_str()), l.recorded.as_deref()]
            .into_iter()
            .flatten()
        {
            lookup.offer(i as u64, spelled, || l.name.clone());
        }
    }
    let mut found = lookup.all();
    found.sort_unstable();
    found.dedup();
    Ok(found)
}

/// The names of `program`'s types that have `text` in them (any case), if
/// it is long enough to mean anything.
pub(crate) fn containing(
    session: &Session,
    program: &turbonop_program::Program<'_>,
    text: &str,
) -> Result<Vec<String>, Error> {
    if text.len() < 3 {
        return Ok(Vec::new());
    }
    let text = text.to_lowercase();
    let catalog = catalog_of(session, &program.debug, &program.files())?;
    let has = |l: &&Layout| l.name.to_lowercase().contains(&text);
    Ok(catalog.iter().filter(has).map(|l| l.name.clone()).collect())
}

/// The types of `debug`, read from `files` (the image first, then its debug
/// files). They are kept (`hexcavator serve` keeps them for the next
/// question) until the files change.
fn catalog_of(
    session: &Session,
    debug: &DebugInfo<'_>,
    files: &[&Path],
) -> Result<std::sync::Arc<Catalog>, Error> {
    session.check()?;
    let catalog = cache::remember(files, session.slice(), "type catalog", || {
        let mut all = debug
            .layouts()
            .map_err(|error| turbonop_program::Error::Format {
                path: files.last().copied().unwrap_or(Path::new("")).to_path_buf(),
                error,
            })?;
        turbonop_par::sort_by(&mut all, |a, b| {
            b.waste().cmp(&a.waste()).then_with(|| a.name.cmp(&b.name))
        });
        Ok::<_, turbonop_program::Error>(Catalog::new(all))
    })?;
    session.check()?;
    Ok(catalog)
}
