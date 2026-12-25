//! A summary of each of many images, for tracking sizes across a product's
//! binaries and builds.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde::Serialize;
use turbonop_advice::findings::WastefulVirtual;
use turbonop_image::{AnyImage, FileType, ImageView as _};
use turbonop_program_model::Size;

use crate::size::{Named, libraries, named};
use crate::{Error, Session};

/// Which images' summaries are wanted, and what of each.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The images, and directories that have them.
    pub paths: &'a [PathBuf],
    /// Whether to look in directories' subdirectories too.
    pub recurse: bool,
    /// How many libraries and compilands of each to list.
    pub limit: usize,
    /// Whether to total the findings too (slower: it reads every symbol).
    pub findings: bool,
}

/// An image, and what became of summarizing it.
#[derive(Clone, Debug, Serialize)]
pub struct Image {
    /// It.
    pub path: PathBuf,
    /// Its summary, or why there is none.
    #[serde(flatten)]
    pub outcome: Outcome,
}

/// An image's summary, or why there is none.
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum Outcome {
    /// Its summary.
    Summary(Summary),
    /// It couldn't be read.
    Unread {
        /// Why.
        error: String,
    },
}

/// A summary of an image.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    /// Its debug information, if any was found.
    pub debug_file: Option<PathBuf>,
    /// Its file's size.
    pub file: u64,
    /// Its sections.
    pub sections: Vec<Part>,
    /// How many libraries it has.
    pub library_count: usize,
    /// The largest (in the file or in memory).
    pub libraries: Vec<Part>,
    /// How many compilands it has.
    pub compiland_count: usize,
    /// The largest.
    pub compilands: Vec<Part>,
    /// Its findings' totals, if asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings: Option<Findings>,
}

/// A part of an image.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Part {
    /// Its name.
    pub name: String,
    /// Its size.
    #[serde(flatten)]
    pub size: Size,
}

/// What findings come to, in bytes of the file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Findings {
    /// Wasted by duplicated data.
    pub duplicate_data_wasted: u64,
    /// Of template families.
    pub template_family_size: u64,
    /// Wasted by virtual functions nothing overrides, but for COM classes'
    /// (interfaces, which other code calls), as `findings` counts them.
    pub wasteful_virtuals_wasted: u64,
    /// Of a file of bytecode: the bytes its packaging wastes, by kind (one
    /// file's may be counted by several).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub packaging_wasted: Vec<PackagingWasted>,
}

/// What one kind of waste in a file's packaging comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackagingWasted {
    /// Which (see [`turbonop_advice::packaging::Kind`]).
    pub kind: &'static str,
    /// The bytes.
    pub wasted_file: u64,
}

/// A summary of each of `request`'s images, in the order of their paths
/// (read in parallel).
///
/// # Errors
///
/// If `session` was cancelled. (An image that can't be read says so in its
/// place.)
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Vec<Image>, Error> {
    let mut paths = Vec::new();
    for path in request.paths {
        if path.is_dir() {
            collect(session, path, request.recurse, &mut paths)?;
        } else {
            paths.push(path.clone());
        }
    }
    paths.sort();
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .min(paths.len().max(1));
    // (Each thread takes the next image as it finishes one.)
    let next = AtomicUsize::new(0);
    let work = || {
        let mut mine = Vec::new();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(path) = paths.get(i) else { break };
            let outcome = match summary(session, path, request) {
                Ok(summary) => Outcome::Summary(summary),
                Err(Error::Cancelled) => return Err(Error::Cancelled),
                Err(e) => Outcome::Unread { error: e.of(path) },
            };
            let path = path.clone();
            mine.push((i, Image { path, outcome }));
        }
        Ok(mine)
    };
    let mut all = Vec::with_capacity(paths.len());
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..threads).map(|_| scope.spawn(work)).collect();
        for thread in threads {
            match thread.join() {
                Ok(mine) => all.extend(mine?),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        Ok::<(), Error>(())
    })?;
    session.check()?;
    all.sort_by_key(|(i, _)| *i);
    Ok(all.into_iter().map(|(_, image)| image).collect())
}

/// The images in `dir` (and its subdirectories, if `recurse`): by what the
/// files are, not their names. (What can't be listed has none.)
fn collect(
    session: &Session,
    dir: &Path,
    recurse: bool,
    out: &mut Vec<PathBuf>,
) -> Result<(), Error> {
    session.check()?;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if recurse {
                collect(session, &path, recurse, out)?;
            }
        } else if is_image(session, &path) {
            out.push(path);
        }
    }
    Ok(())
}

/// Whether the file at `path` is a linked image (an executable or shared
/// library, not an object, a dump, or a debug file).
fn is_image(session: &Session, path: &Path) -> bool {
    let Ok(data) = turbonop_member::open(path) else {
        return false;
    };
    AnyImage::parse_with(&data, session.slice()).is_ok_and(|i| i.kind() == FileType::Linked)
}

fn summary(session: &Session, path: &Path, request: &Request<'_>) -> Result<Summary, Error> {
    let opened = session.open_or_infer(path, None)?;
    let found = opened.missing_debug().is_none();
    let program = opened.program()?;
    let model = program.model()?;
    session.check()?;
    // (Without debug information, only a debug map says whose its bytes are.)
    let libraries = libraries(model, |s| s.file.max(s.vm));
    let compilands = named(
        model.totals(|p| Some(p.compiland)),
        |s| s.file.max(s.vm),
        |c| model.compilands.get(c as usize).map(|c| c.name.as_str()),
    );
    let largest = |all: Vec<Named>| {
        all.into_iter()
            .take(request.limit)
            .map(Part::from)
            .collect()
    };
    let findings = if request.findings {
        let symbols = program.symbols()?;
        session.check()?;
        let found = turbonop_advice::findings::find(&program.image, &program.debug, symbols);
        Some(Findings {
            duplicate_data_wasted: found.duplicates.iter().map(|d| d.wasted().file).sum(),
            template_family_size: found.families.iter().map(|t| t.size.file).sum(),
            wasteful_virtuals_wasted: found
                .virtuals
                .iter()
                .filter(|v| !v.com)
                .map(WastefulVirtual::wasted)
                .sum(),
            packaging_wasted: found
                .packaging
                .iter()
                .map(|g| PackagingWasted {
                    kind: g.kind.name(),
                    wasted_file: g.size(),
                })
                .collect(),
        })
    } else {
        None
    };
    Ok(Summary {
        debug_file: found.then(|| opened.debug_path().to_path_buf()),
        file: opened.data().len() as u64,
        sections: model
            .sections
            .iter()
            .map(|s| {
                // (No more than there is, whatever a damaged header says.)
                let mut size = s.size;
                size.file = size.file.min(opened.data().len() as u64);
                let name = s.name.clone();
                Part { name, size }
            })
            .collect(),
        library_count: libraries.len(),
        libraries: largest(libraries),
        compiland_count: compilands.len(),
        compilands: largest(compilands),
        findings,
    })
}

impl From<Named> for Part {
    fn from(Named { name, size, .. }: Named) -> Self {
        Self { name, size }
    }
}
