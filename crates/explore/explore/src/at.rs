//! What is at an address of an image, or an offset in a file.

use std::path::Path;

use serde::{Serialize, Serializer};
use turbonop_image::{AnyImage, FileType, Format, ImageView};
use turbonop_program::Opened;
use turbonop_program::maps::{Counting, Files, maps_of};
use turbonop_size::sources::{Maps, Source};

use crate::{Address, Error, Session};

/// Where to look.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image, object, or library.
    pub image: &'a Path,
    /// Its debug information, if it isn't to be found.
    pub debug: Option<&'a Path>,
    /// The address, relative to the image's start; or, if nothing is there,
    /// at its preferred base.
    pub address: u64,
    /// Whether it is an offset in the file instead.
    pub in_file: bool,
}

/// What is there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    /// The address, as the format's own tools show it; none, if an offset
    /// was asked of.
    pub address: Option<Address>,
    /// The address, relative to the image's start.
    pub rva: Option<Address>,
    /// Where it is in the file, if that is what the sources' ranges are of:
    /// asked by an offset; or in a WebAssembly module, whose sections have
    /// no addresses in its memory.
    pub file_offset: Option<u64>,
    /// What each data source says is there.
    pub ranges: Vec<Range>,
    /// Every name of the symbol there.
    pub symbols: Vec<Name>,
    /// That no debug information was found, and what the answer rests on
    /// instead, if so.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// What a data source says is at an address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Range {
    /// The data source, by its name (`sections`).
    #[serde(serialize_with = "source_name")]
    pub data_source: Source,
    /// What it calls it.
    pub name: String,
    /// Where that begins.
    pub start: Address,
    /// Where it ends.
    pub end: Address,
}

/// A symbol's name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Name {
    /// The name.
    pub name: String,
    /// The symbol's kind (`Function`).
    pub kind: &'static str,
    /// Whether the linker folded it into another.
    pub folded: bool,
}

fn source_name<S: Serializer>(source: &Source, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(source.name())
}

/// What is at an address.
///
/// # Errors
///
/// A file that can't be read; [`Error::NotFound`], if nothing is there.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let Request {
        image: path,
        debug,
        address,
        in_file,
    } = *request;
    session.check()?;
    let data = turbonop_member::open(path).map_err(|error| turbonop_program::Error::Io {
        path: path.to_path_buf(),
        error,
    })?;
    let image = AnyImage::parse_with(&data, session.slice()).ok();
    let object = image.as_ref().is_none_or(|i| i.kind() != FileType::Linked);
    let pe = image.as_ref().is_some_and(|i| i.format() == Format::Pe);
    let base = image.as_ref().map_or(0, ImageView::image_base);
    // (A WebAssembly module's sections aren't where its addresses are; those
    // of bitcode, in a library too, are offsets.)
    let by_offset = |i: &&AnyImage<'_>| matches!(i.format(), Format::Wasm | Format::Bitcode);
    let offset = match image.as_ref().filter(by_offset) {
        _ if in_file => Some(address),
        Some(i) => i.address_to_offset(address),
        None => None,
    };
    drop(image);
    drop(data);
    let opened = match Opened::open_or_infer(path, debug, session.slice()) {
        _ if object => None,
        Ok(o) => Some(o),
        Err(e) if debug.is_some() => return Err(e.into()),
        Err(_) => None,
    };
    // (What the image shows names its functions, but no compiland of any.)
    let described = opened.as_ref().is_some_and(|o| o.missing_debug().is_none());
    let compared = opened.is_some() && !session.archives().is_empty();
    // (Every format's; COFF groups are a PE image's, segments the others'.)
    let mut sources = vec![Source::Sections];
    match (pe, described) {
        (true, true) => sources.push(Source::Groups),
        (true, false) => {}
        (false, _) => sources.push(Source::Segments),
    }
    sources.push(Source::Symbols);
    if object {
        sources.push(Source::ArMembers);
    } else if described {
        sources.extend([Source::CompileUnits, Source::Libraries]);
    } else if compared {
        sources.push(Source::Libraries);
    }
    session.check()?;
    let files = Files {
        debug,
        archives: session.archives(),
        ..Files::of(path)
    };
    let maps = maps_of(&files, &sources, Counting::default(), session.slice())?;
    let nothing = || {
        let place = if in_file { "file" } else { "image" };
        Error::NotFound(format!(
            "{}: nothing is at {address:#x} in the {place}",
            path.display()
        ))
    };
    let (address, ranges) = match offset {
        Some(offset) => (address, labels(&maps, offset, true)),
        None => [Some(address), address.checked_sub(base)]
            .into_iter()
            .flatten()
            .map(|a| (a, labels(&maps, a, false)))
            .find(|(_, found)| !found.is_empty())
            .ok_or_else(nothing)?,
    };
    if ranges.is_empty() {
        return Err(nothing());
    }
    let mut names = Vec::new();
    let mut shown = address.wrapping_add(base);
    if !in_file && let Some(opened) = &opened {
        let program = opened.program()?;
        let symbols = program.symbols()?;
        shown = program.image.shown_address(address);
        let before = &symbols[..symbols.partition_point(|s| s.addr <= address)];
        let start = before.iter().rev().find(|s| {
            let size = s.size.vm.max(s.size.file).max(1);
            !s.folded && address - s.addr < size
        });
        if let Some(start) = start.map(|s| s.addr) {
            let first = before.partition_point(|s| s.addr < start);
            names = symbols[first..]
                .iter()
                .take_while(|s| s.addr == start)
                .map(|s| Name {
                    name: s.name.clone(),
                    kind: s.kind.label(),
                    folded: s.folded,
                })
                .collect();
        }
    }
    Ok(Response {
        address: (!in_file).then_some(Address(shown)),
        rva: (!in_file).then_some(Address(address)),
        file_offset: offset,
        ranges,
        symbols: names,
        notes: maps
            .inferred
            .then(|| turbonop_program::inferred_note(path, maps.refused.as_deref()))
            .into_iter()
            .collect(),
    })
}

/// What each source of `maps` has at `address`.
fn labels(maps: &Maps, address: u64, in_file: bool) -> Vec<Range> {
    maps.sources
        .iter()
        .filter_map(|(source, map)| {
            let map = if in_file { &map.file } else { &map.vm };
            let e = map.get(address)?;
            Some(Range {
                data_source: *source,
                name: maps.labels.name(e.label).to_string(),
                start: Address(e.start),
                end: Address(e.end),
            })
        })
        .collect()
}
