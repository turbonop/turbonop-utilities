//! The archives given beside a linked image, which it may have been linked
//! with (see [`turbonop_program_model::archives`]).

use std::path::{Path, PathBuf};

use turbonop_image::{AnyImage, FileType, ImageView};
use turbonop_macho::SliceChoice;
use turbonop_mmap::Mmap;
use turbonop_program_model::Model;
use turbonop_program_model::archives::{self, Archive};

use crate::Error;

/// An archive given, and its bytes.
pub(crate) type Given = (PathBuf, Mmap);

/// Opens the archives at `paths`, for the image `image` at `path`.
///
/// # Errors
///
/// If `image` isn't linked native code, or one of them can't be read, isn't
/// a static library, or is of another instruction set.
pub(crate) fn open(
    paths: &[PathBuf],
    path: &Path,
    image: &AnyImage<'_>,
    slice: SliceChoice,
) -> Result<Vec<Given>, Error> {
    let refused = |path: &Path, why: String| {
        Error::io(path)(std::io::Error::new(std::io::ErrorKind::InvalidInput, why))
    };
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    if image.kind() != FileType::Linked || image.bytecode().is_some() {
        let why = "it isn't linked native code: archives (--archive) are compared with what was linked from them";
        return Err(refused(path, why.into()));
    }
    let mut out: Vec<Given> = Vec::with_capacity(paths.len());
    for path in paths {
        let data = turbonop_member::open(path).map_err(Error::io(path))?;
        let library = parse(&data, image, slice).map_err(Error::format(path))?;
        if library.static_library().is_none() {
            return Err(refused(path, "not a static library (an archive)".into()));
        }
        if library.arch() != image.arch() {
            let (theirs, ours) = (library.arch().name(), image.arch().name());
            return Err(refused(
                path,
                format!("its objects are for {theirs}, and the image is for {ours}"),
            ));
        }
        out.push((path.clone(), data));
    }
    Ok(out)
}

/// The archive `data`: of a universal file, that of `image`'s instruction
/// set, if it has one, whatever `slice` chooses.
fn parse<'a>(
    data: &'a [u8],
    image: &AnyImage<'_>,
    slice: SliceChoice,
) -> Result<AnyImage<'a>, turbonop_core::Error> {
    let chosen = AnyImage::parse_with(data, slice);
    let is_its = |a: &AnyImage<'_>| a.arch() == image.arch();
    if !turbonop_macho::is_fat(data) || chosen.as_ref().is_ok_and(is_its) {
        return chosen;
    }
    let others = SliceChoice::names().filter_map(|n| SliceChoice::named(&n));
    let mut others = others.filter_map(|s| AnyImage::parse_with(data, s).ok());
    others.find(is_its).map_or(chosen, Ok)
}

/// Names the libraries of `model` (`image`'s) that aren't known, as far as
/// `given` show them.
pub(crate) fn name(
    model: &mut Model,
    image: &AnyImage<'_>,
    given: &[(&Path, &[u8])],
    slice: SliceChoice,
) {
    // (Read before: none fails now.)
    let read: Vec<(String, AnyImage<'_>)> = given
        .iter()
        .filter_map(|(path, data)| {
            Some((path.display().to_string(), parse(data, image, slice).ok()?))
        })
        .collect();
    let all: Vec<Archive<'_>> = read
        .iter()
        .filter_map(|(name, image)| {
            Some(Archive {
                name,
                library: image.static_library()?,
            })
        })
        .collect();
    archives::name(model, image, &all);
}
