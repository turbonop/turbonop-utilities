//! An image's sizes by section (and COFF group), library, and compiland,
//! from its debug information or its map.

use std::path::PathBuf;

use serde::Serialize;
use turbonop_image::{AnyImage, FileType, Format, ImageView as _};
use turbonop_program::maps::{Files, model_of_map, shares_note};
use turbonop_program_model::libraries::{self, Known};
use turbonop_program_model::{Model, NO_GROUP, Piece, Size};
use turbonop_size::describe;
use turbonop_size::sources::Source;

use crate::{Error, Session};

/// An image's sizes.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Overview {
    /// Its architecture, as its header names it.
    pub arch: String,
    /// What says whose its bytes are.
    pub debug: DebugSource,
    /// Its sections.
    pub sections: Vec<SectionSize>,
    /// All of them.
    pub total: Size,
    /// Its libraries, by size in the file (none, if nothing says which
    /// there are).
    pub libraries: Vec<Named>,
    /// Its compilands (its object files, or compile units), by size in the
    /// file.
    pub compilands: Vec<Named>,
    /// How much of it is known to be some compiland's.
    pub attributed: Attributed,
    /// How its libraries are known, or why they aren't, if the linker's own
    /// word isn't what they rest on.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// What says whose an image's bytes are.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "kind", content = "path")]
pub enum DebugSource {
    /// A PDB.
    Pdb(PathBuf),
    /// A file with its DWARF (the image itself, it may be).
    Dwarf(PathBuf),
    /// Its linker's map.
    Map(PathBuf),
    /// A Mach-O image's own debug map: what each object has of it. (The
    /// objects themselves, which have its debug information, aren't found.)
    DebugMap(PathBuf),
    /// What a .NET program compiled ahead of time keeps for its runtime, with
    /// no other debug information found.
    NativeAot(PathBuf),
    /// None: the image's own symbols, compared with the archives given.
    Archives(PathBuf),
}

/// A section, or one of its COFF groups.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SectionSize {
    /// Its name.
    pub name: String,
    /// Its size.
    #[serde(flatten)]
    pub size: Size,
    /// How much of that in memory is padding.
    pub padding: u64,
    /// What it holds, if its name says.
    pub description: Option<&'static str>,
    /// Its COFF groups (a PE image's).
    pub groups: Vec<SectionSize>,
}

/// A library or a compiland.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Named {
    /// Its name (empty, if not known).
    pub name: String,
    /// Its size.
    #[serde(flatten)]
    pub size: Size,
    /// Whether that some of it is a library's is only likely.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub likely: bool,
    /// Whether it is less than that: only possible.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub possible: bool,
}

/// How much of an image is known to be some compiland's. (The rest are the
/// linker's own tables, padding, and so on.)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Attributed {
    /// That much.
    #[serde(flatten)]
    pub size: Size,
    /// Of this: the COFF groups, or, without any, the sections.
    pub of: Size,
    /// Whether it is of the COFF groups.
    pub of_groups: bool,
}

/// An image's sizes by its sections, libraries, and compilands; `None`, if
/// it has only its own data sources to go by: an object or library, or an
/// image with a Unix linker's map (or a module with a source map).
///
/// # Errors
///
/// If a file can't be read, or isn't what it is given as; if no debug
/// information is found ([`turbonop_program::Error::NoDebug`]); or
/// `session` was cancelled.
pub fn overview(session: &Session, files: &Files<'_>) -> Result<Option<Overview>, Error> {
    let of = |image: &AnyImage<'_>, model: &Model, debug| Some(described(image, model, debug));
    let mut found = with_model(session, files, of, |_| Ok(None))?;
    // (Its libraries, and compilands.)
    let shown = [Source::Libraries, Source::CompileUnits];
    let note = || shares_note(files, &shown, session.slice());
    if let Some(found) = &mut found {
        found.notes.extend(note());
    }
    Ok(found)
}

/// The facts of an image as SizeBench has them, one per line, sorted.
///
/// # Errors
///
/// As [`overview`]; and of what that has nothing to say of.
pub fn sizebench(session: &Session, files: &Files<'_>) -> Result<Vec<String>, Error> {
    with_model(
        session,
        files,
        |_, model, _| turbonop_size::report::sizebench_lines(model),
        |why| {
            let what = match why {
                NoModel::NotDebug(e) => return Err(e),
                NoModel::NotLinked => "--sizebench reads linked images, not objects or libraries",
                NoModel::UnixMap => {
                    "--sizebench reads debug information (or a PE image's map), not a Unix linker's map"
                }
            };
            Err(Error::NotFound(format!(
                "{}: {what}",
                files.image.display()
            )))
        },
    )
}

/// Why a file has no model.
enum NoModel {
    NotLinked,
    UnixMap,
    /// What is given for a WebAssembly module isn't debug information: a
    /// source map, it may be, which labels its compile units.
    NotDebug(Error),
}

/// What `with` makes of the model of `files`' image, or `without`, if there
/// is none.
fn with_model<T>(
    session: &Session,
    files: &Files<'_>,
    with: impl FnOnce(&AnyImage<'_>, &Model, DebugSource) -> T,
    without: impl FnOnce(NoModel) -> Result<T, Error>,
) -> Result<T, Error> {
    session.check()?;
    let path = files.image;
    let data = turbonop_member::open(path).map_err(turbonop_program::Error::io(path))?;
    let linked = (!turbonop_size::objects::is_input(&data))
        .then(|| AnyImage::parse_with(&data, session.slice()).ok())
        .flatten()
        .filter(|i| i.kind() == FileType::Linked);
    let Some(image) = linked else {
        return without(NoModel::NotLinked);
    };
    if let Some(map) = files.map {
        // (A PE image's map is a model; a Unix linker's labels the data
        // sources.)
        if image.coff().is_none() {
            return without(NoModel::UnixMap);
        }
        let (model, _) = model_of_map(&image, map)?;
        return Ok(with(&image, &model, DebugSource::Map(map.to_path_buf())));
    }
    let debug = files.debug.or(files.debug_file);
    let opened = match session.open(path, debug) {
        Err(e @ Error::Program(_)) if debug.is_some() && image.format() == Format::Wasm => {
            return without(NoModel::NotDebug(e));
        }
        // (No debug information; but the linker's record of its objects, or
        // archives to find them in.)
        Err(Error::Program(e @ turbonop_program::Error::NoDebug { .. }))
            if debug.is_none()
                && (!image.macho_image().is_none_or(|m| m.debug_map().is_empty())
                    || !session.archives().is_empty()) =>
        {
            // (What is wrong with an archive is said.)
            session
                .open_or_infer(path, None)
                .map_err(|found| match found {
                    Error::Program(turbonop_program::Error::NoDebug { .. }) => Error::Program(e),
                    found => found,
                })?
        }
        opened => opened?,
    };
    let program = opened.program()?;
    let model = program.model()?;
    session.check()?;
    let debug = opened.debug_path().to_path_buf();
    let has_map = !image.macho_image().is_none_or(|m| m.debug_map().is_empty());
    let debug = if opened.missing_debug().is_some() && program.debug.native_aot().is_some() {
        DebugSource::NativeAot(debug)
    } else if opened.missing_debug().is_some() && !has_map {
        DebugSource::Archives(debug)
    } else if opened.missing_debug().is_some() {
        DebugSource::DebugMap(debug)
    } else if program.debug.pdb().is_some() {
        DebugSource::Pdb(debug)
    } else {
        DebugSource::Dwarf(debug)
    };
    Ok(with(&image, model, debug))
}

fn described(image: &AnyImage<'_>, model: &Model, debug: DebugSource) -> Overview {
    let format = image.format();
    let sum = |sizes: &mut dyn Iterator<Item = Size>| sizes.fold(Size::default(), |a, s| a + s);
    let total = sum(&mut model.sections.iter().map(|s| s.size));
    // (COFF groups are a PE image's; other formats' sections stand alone.)
    let of_groups = model.has_named_groups();
    let attributed = if of_groups {
        model.totals(|p| (p.group != NO_GROUP).then_some(()))
    } else {
        model.totals(|_| Some(()))
    };
    Overview {
        // (A Mach-O image's by its CPU subtype too: `arm64e`.)
        arch: match image.macho() {
            Some(m) => m.header().cputype.arch_name(m.header().cpusubtype),
            None => model.arch.map_or("unknown", |a| a.name()).to_string(),
        },
        debug,
        sections: sections(model, format),
        total,
        libraries: libraries(model, |s| s.file),
        notes: libraries::note(&model.libraries_known(), format)
            .into_iter()
            .collect(),
        compilands: named(
            model.totals(|p| Some(p.compiland)),
            |s| s.file,
            |c| model.compilands.get(c as usize).map(|c| c.name.as_str()),
        ),
        attributed: Attributed {
            size: attributed.get(&()).map_or(Size::default(), |t| t.size),
            of: if of_groups {
                sum(&mut model.groups.iter().map(|g| g.size))
            } else {
                total
            },
            of_groups,
        },
    }
}

fn sections(model: &Model, format: Format) -> Vec<SectionSize> {
    model
        .sections
        .iter()
        .enumerate()
        .map(|(i, s)| SectionSize {
            name: s.name.clone(),
            size: s.size,
            padding: s.vm_padding,
            description: describe::section(format, &s.name),
            groups: model
                .groups
                .iter()
                .filter(|g| g.section as usize == i)
                .map(|g| SectionSize {
                    name: g.name.clone(),
                    size: g.size,
                    padding: g.padding.vm,
                    description: describe::group(&g.name),
                    groups: Vec::new(),
                })
                .collect(),
        })
        .collect()
}

/// The libraries of `model`, the largest first: what isn't known to be any
/// one's (or known to be none's) without a name, if some is.
pub(crate) fn libraries(model: &Model, rank: impl Fn(Size) -> u64) -> Vec<Named> {
    // (Of compilands in no library, those known to be in none are apart.)
    let library = |p: &Piece| {
        let c = model.compilands.get(p.compiland as usize)?;
        let l = model.libraries.get(c.library as usize)?;
        Some((c.library, l.name.is_empty() && c.library_known.is_known()))
    };
    let totals = model.totals(library);
    let keys: Vec<(u32, bool)> = totals.keys().copied().collect();
    let likely = |library: u32| {
        let mut all = model.compilands.iter();
        all.any(|c| c.library == library && c.library_known == Known::Sources)
    };
    let mut out = named((0u32..).zip(totals.into_values()), rank, |i| {
        let (library, none) = *keys.get(i as usize)?;
        Some(match model.libraries.get(library as usize) {
            _ if none => libraries::NO_LIBRARY,
            Some(l) => l.name.as_str(),
            None => "",
        })
    });
    if out.iter().all(|l| l.name.is_empty()) {
        out.clear();
    }
    for l in &mut out {
        let index = model.libraries.iter().position(|x| x.name == l.name);
        l.likely = index.is_some_and(|i| likely(u32::try_from(i).unwrap_or(u32::MAX)));
    }
    out
}

/// Each of `totals` with its name, the largest first by `rank` (of equals,
/// by its size in the file, then in memory).
pub(crate) fn named<'m>(
    totals: impl IntoIterator<Item = (u32, turbonop_program_model::Totals)>,
    rank: impl Fn(Size) -> u64,
    name: impl Fn(u32) -> Option<&'m str>,
) -> Vec<Named> {
    let mut all: Vec<(u32, Size)> = totals.into_iter().map(|(i, t)| (i, t.size)).collect();
    all.sort_by_key(|&(i, s)| (std::cmp::Reverse((rank(s), s.file, s.vm)), i));
    all.into_iter()
        .map(|(i, size)| Named {
            name: name(i).unwrap_or_default().to_string(),
            size,
            likely: false,
            possible: false,
        })
        .collect()
}
