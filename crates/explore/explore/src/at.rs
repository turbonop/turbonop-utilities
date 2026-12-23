//! What is at an address of an image, or an offset in a file.

use std::path::Path;

use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use turbonop_image::{AnyImage, FileType, Format, ImageView};
use turbonop_mmap::Mmap;
use turbonop_program::Opened;
use turbonop_program::maps::{Files, maps_of};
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
pub struct Response {
    /// The address, relative to the image's start (or the offset, if that
    /// was asked of).
    pub address: Address,
    /// Where it is in the file, if that is what the sources' ranges are of:
    /// asked by an offset; or in a WebAssembly module, whose sections have
    /// no addresses in its memory.
    pub offset: Option<Address>,
    /// What each source says is there.
    #[serde(serialize_with = "by_source")]
    pub sources: Vec<(Source, Range)>,
    /// Every name of the symbol there.
    pub symbols: Vec<Name>,
    /// That no debug information was found, and what the answer rests on
    /// instead, if so.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// What a source says is at an address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Range {
    /// What it calls it.
    pub label: String,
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

fn by_source<S: Serializer>(all: &[(Source, Range)], serializer: S) -> Result<S::Ok, S::Error> {
    let mut map = serializer.serialize_map(Some(all.len()))?;
    for (source, range) in all {
        map.serialize_entry(source.name(), range)?;
    }
    map.end()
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
    let data = Mmap::open(path).map_err(|error| turbonop_program::Error::Io {
        path: path.to_path_buf(),
        error,
    })?;
    let image = AnyImage::parse_with(&data, session.slice()).ok();
    let object = image.as_ref().is_none_or(|i| i.kind() != FileType::Linked);
    let pe = image.as_ref().is_some_and(|i| i.format() == Format::Pe);
    let base = image.as_ref().map_or(0, ImageView::image_base);
    // (A module's sections aren't where its addresses are.)
    let wasm = image.as_ref().filter(|i| i.format() == Format::Wasm);
    let offset = match wasm {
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
    }
    session.check()?;
    let files = Files {
        debug,
        ..Files::of(path)
    };
    let maps = maps_of(&files, &sources, false, session.slice())?;
    let nothing = || {
        let place = if in_file { "file" } else { "image" };
        Error::NotFound(format!(
            "{}: nothing is at {address:#x} in the {place}",
            path.display()
        ))
    };
    let (address, sources) = match offset {
        Some(offset) => (address, labels(&maps, offset, true)),
        None => [Some(address), address.checked_sub(base)]
            .into_iter()
            .flatten()
            .map(|a| (a, labels(&maps, a, false)))
            .find(|(_, found)| !found.is_empty())
            .ok_or_else(nothing)?,
    };
    if sources.is_empty() {
        return Err(nothing());
    }
    let mut names = Vec::new();
    if !in_file && let Some(opened) = &opened {
        let program = opened.program()?;
        let symbols = program.symbols()?;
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
        address: Address(address),
        offset: offset.map(Address),
        sources,
        symbols: names,
        note: maps.inferred.then(|| turbonop_program::inferred_note(path)),
    })
}

/// What each source of `maps` has at `address`.
fn labels(maps: &Maps, address: u64, in_file: bool) -> Vec<(Source, Range)> {
    maps.sources
        .iter()
        .filter_map(|(source, map)| {
            let map = if in_file { &map.file } else { &map.vm };
            let e = map.get(address)?;
            let range = Range {
                label: maps.labels.name(e.label).to_string(),
                start: Address(e.start),
                end: Address(e.end),
            };
            Some((*source, range))
        })
        .collect()
}
