//! What the bytes of an image are: by section (and COFF group), library,
//! and compiland; or by any data sources, as Google's Bloaty reports them,
//! of several images summed, and what changed from others.

mod addresses;
mod config;
mod names;
mod overview;
mod rows;
mod table;

pub use addresses::{Addresses, NameAddresses, addresses};
pub use config::{
    BuiltIn, Custom, InFormat, Rewrite, Sources, assembly_sources, configuration, sources,
};
pub use names::{MangledName, MangledNames, mangled_names};
pub use overview::{Attributed, DebugSource, Named, Overview, SectionSize, overview, sizebench};
pub(crate) use overview::{libraries, named};
pub use rows::Rows;
pub use table::{Table, table};

use std::path::{Path, PathBuf};
use std::sync::Arc;

use regex::Regex;
use turbonop_image::{AnyImage, BytecodeKind, Format, ImageView as _};
use turbonop_program::maps::{
    Charge, Counting, Files, libraries_note, maps_of, shares_note, source_map_for,
};
use turbonop_size::custom::CustomSource;
use turbonop_size::rollup::{Options, Report, Rollup};
use turbonop_size::sources::{Maps, Source};

use crate::{Error, Session};

/// The images whose bytes are asked about.
#[derive(Clone, Copy, Debug)]
pub struct Images<'a> {
    /// The image (or object, or library), and what is given for it.
    pub image: Files<'a>,
    /// The base image that what changed is from, and what is given for it.
    pub base: Option<Files<'a>>,
    /// More images, summed with the first (each with the debug information
    /// found for it).
    pub more: &'a [PathBuf],
    /// More base images, likewise.
    pub more_bases: &'a [PathBuf],
    /// WebAssembly modules' source maps, each by its module's ID (see
    /// [`source_map_for`]).
    pub source_maps: &'a [(String, PathBuf)],
    /// What of them is counted, and as whose.
    pub counting: Counting,
}

/// What labels bytes in a report.
#[derive(Clone, Debug)]
pub struct DataSource {
    /// Its name.
    pub name: String,
    /// The source, or the one a custom source is made from.
    pub source: Source,
    /// How that is, for a custom source.
    pub custom: Option<CustomSource>,
}

impl From<Source> for DataSource {
    fn from(source: Source) -> Self {
        Self {
            name: source.name().to_string(),
            source,
            custom: None,
        }
    }
}

/// A report that is asked for.
#[derive(Clone, Copy, Debug)]
pub struct ReportRequest<'a> {
    /// Of which images.
    pub images: Images<'a>,
    /// By what: each source's labels under those of the one before.
    pub sources: &'a [DataSource],
    /// Only regions some label of which matches; the rest are counted as
    /// left out.
    pub filter: Option<&'a Regex>,
    /// Which rows it has, and their order.
    pub rows: Options,
}

/// An answer, and what is to be said of it: of each image no debug
/// information was found for, that, and what the answer rests on instead.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Noted<T> {
    /// The answer.
    #[serde(flatten)]
    pub answer: T,
    /// What is to be said.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Reports the sizes of `request`'s images (or what changed of them) by its
/// data sources.
///
/// # Errors
///
/// If a file can't be read, or isn't what it is given as; if a data source
/// needs debug information that isn't found; or `session` was cancelled.
pub fn report(session: &Session, request: &ReportRequest<'_>) -> Result<Noted<Report>, Error> {
    let images = &request.images;
    let mut reader = Reader::new(session, images);
    let mut rollup = |first: &Files<'_>, more: &[PathBuf]| -> Result<Rollup, Error> {
        let mut rollup = Rollup::default();
        let all = std::iter::once(*first).chain(more.iter().map(|p| Files::of(p)));
        for (i, files) in all.enumerate() {
            let maps = customized(reader.maps(&files, request.sources)?, request.sources);
            if i == 0 {
                rollup = Rollup::filtered(&maps, request.filter);
            } else {
                rollup.add_maps_filtered(&maps, request.filter);
            }
            // (Large maps nothing keeps take a while to free.)
            turbonop_program::dispose(maps);
        }
        Ok(rollup)
    };
    let mut now = rollup(&images.image, images.more)?;
    let base = match &images.base {
        Some(base) => {
            let mut old = rollup(base, images.more_bases)?;
            now.pair_rust_builds(&mut old);
            Some(old)
        }
        None => None,
    };
    let names: Vec<&str> = request.sources.iter().map(|s| s.name.as_str()).collect();
    let mut report = Report::new(&names, &now, base.as_ref(), &request.rows);
    // What its sections hold, if its images (and base images) are of one
    // format.
    let mut formats = std::iter::once(images.image.image)
        .chain(images.more.iter().map(PathBuf::as_path))
        .chain(images.base.iter().map(|b| b.image))
        .chain(images.more_bases.iter().map(PathBuf::as_path))
        .map(|p| format_of(p, session));
    let first = formats.next().flatten();
    report.format = first.filter(|f| formats.all(|g| g == Some(*f)));
    Ok(Noted {
        answer: report,
        notes: reader.notes,
    })
}

/// What each data source says of every byte of the (first) image.
///
/// # Errors
///
/// As [`report`].
pub fn maps(
    session: &Session,
    images: &Images<'_>,
    sources: &[DataSource],
) -> Result<Arc<Maps>, Error> {
    Reader::new(session, images).maps(&images.image, sources)
}

/// Reads images' maps, noting which are without debug information.
struct Reader<'a> {
    session: &'a Session,
    images: &'a Images<'a>,
    notes: Vec<String>,
    /// Whether the libraries were asked for (not only among all there is),
    /// so that how they are known is to be said.
    of_libraries: bool,
}

impl<'a> Reader<'a> {
    fn new(session: &'a Session, images: &'a Images<'a>) -> Self {
        Self {
            session,
            images,
            notes: Vec::new(),
            of_libraries: true,
        }
    }

    fn maps(&mut self, files: &Files<'_>, sources: &[DataSource]) -> Result<Arc<Maps>, Error> {
        self.session.check()?;
        let source_map = match files.debug_file {
            Some(_) => None,
            None => source_map_for(files.image, self.images.source_maps),
        };
        let files = Files {
            debug_file: files.debug_file.or(source_map.as_deref()),
            archives: self.session.archives(),
            ..*files
        };
        let sources: Vec<Source> = sources.iter().map(|s| s.source).collect();
        let counting = self.images.counting;
        if counting.constants == Charge::ToUsers && !is_bytecode(files.image) {
            return Err(Error::Request(format!(
                "{}: only a file of Java's or Android's bytecode has constants that can be \
                 charged to what uses them",
                files.image.display()
            )));
        }
        let maps = maps_of(&files, &sources, counting, self.session.slice())?;
        self.notes.extend(maps.notes.iter().cloned());
        if sources.contains(&Source::Libraries)
            && self.of_libraries
            && let Some(note) = libraries_note(&files, self.session.slice())
        {
            let path = files.image.display();
            self.notes.push(format!("{path}: {note}"));
        }
        self.notes
            .extend(shares_note(&files, &sources, self.session.slice()));
        if maps.inferred {
            self.notes.push(turbonop_program::inferred_note(
                files.image,
                maps.refused.as_deref(),
            ));
        }
        Ok(maps)
    }
}

/// `maps` with custom sources' labels rewritten (a copy, if there are any:
/// the maps may be kept).
fn customized(maps: Arc<Maps>, sources: &[DataSource]) -> Arc<Maps> {
    if sources.iter().all(|s| s.custom.is_none()) {
        return maps;
    }
    let mut maps = Arc::unwrap_or_clone(maps);
    for (i, s) in sources.iter().enumerate() {
        if let Some(c) = &s.custom {
            c.apply(&mut maps, i);
        }
    }
    Arc::new(maps)
}

/// The format of the image at `path` (none for an archive, a universal
/// Mach-O file, or what isn't an image).
pub fn format_of(path: &Path, session: &Session) -> Option<Format> {
    let data = turbonop_member::open(path).ok()?;
    let image = AnyImage::parse_with(&data, session.slice()).ok()?;
    Some(image.format())
}

/// Whether the file at `path` is one of Java's or Android's bytecode.
fn is_bytecode(path: &Path) -> bool {
    turbonop_member::open(path).is_ok_and(|data| BytecodeKind::of(&data).is_some())
}

/// Whether the file at `path` is a .NET assembly (or netmodule).
pub fn is_assembly(path: &Path) -> bool {
    turbonop_member::open(path).is_ok_and(|data| turbonop_program_model::clr::is_managed(&data))
}
