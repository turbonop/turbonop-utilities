//! `hexcavator at`: what is at an address of an image, or an offset in a
//! file.

use std::fmt::Write as _;
use std::path::Path;

use serde_json::{Map, Value, json};
use turbonop_image::{AnyImage, Format, ImageView};
use turbonop_mmap::Mmap;
use turbonop_size::sources::{Maps, Source};

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = "\
What is at an address: its section, symbol, object, and library (and COFF
group, or segment), each with where it begins and ends, and every name the
symbol there has. An address is hexadecimal (0x optional): relative to the
image's start, as `hexcavator symbols` gives it; or, if nothing is there,
as the image's tools show it, with its preferred base added. (A WebAssembly
module's sections have no addresses in its memory: where they begin and end
is given in the file.)";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::flag(
        &["file"],
        "it is an offset in the file, not an address (of any file: an object or a library too)",
    ),
    options::DEBUG,
    options::JSON,
];

pub(crate) fn run(args: &Arguments, slice: turbonop_macho::SliceChoice) -> Outcome {
    let (path, address) = args.image_with("address")?;
    let address = turbonop_program::addresses::hexadecimal(address)
        .ok_or_else(|| options::misused(format!("'{address}' is not a hexadecimal address")))?;
    let debug = args.path("debug");
    let found = find(&path, debug.as_deref(), address, args.has("file"), slice)?;
    let text = if args.has("json") {
        format!("{}\n", found.json())
    } else {
        found.text()
    };
    Ok(crate::out::print(text.as_bytes()))
}

/// What is at an address.
struct Found {
    address: u64,
    /// Where it is in the file, if that is what `sources` are of.
    offset: Option<u64>,
    /// Each source's label there, and where it begins and ends.
    sources: Vec<(Source, String, u64, u64)>,
    /// The symbol's names: each, its kind, and whether it was folded.
    names: Vec<(String, &'static str, bool)>,
}

fn find(
    path: &Path,
    debug: Option<&Path>,
    address: u64,
    in_file: bool,
    slice: turbonop_macho::SliceChoice,
) -> Result<Found, String> {
    let data = Mmap::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let image = AnyImage::parse_with(&data, slice).ok();
    let object = image
        .as_ref()
        .is_none_or(|i| i.kind() != turbonop_image::FileType::Linked);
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
    let opened = match turbonop_program::Opened::open_with(path, debug, slice) {
        _ if object => None,
        Ok(o) => Some(o),
        Err(e) if debug.is_some() => return Err(e.to_string()),
        Err(_) => None,
    };
    // (Every format's; COFF groups are a PE image's, segments the others'.)
    let mut sources = vec![Source::Sections];
    match (pe, &opened) {
        (true, Some(_)) => sources.push(Source::Groups),
        (true, None) => {}
        (false, _) => sources.push(Source::Segments),
    }
    sources.push(Source::Symbols);
    if object {
        sources.push(Source::ArMembers);
    } else if opened.is_some() {
        sources.extend([Source::CompileUnits, Source::Libraries]);
    }
    let maps = crate::size::maps_of(path, debug, None, None, &sources, false, slice)?;
    let nothing = || {
        let place = if in_file { "file" } else { "image" };
        format!(
            "{}: nothing is at {address:#x} in the {place}",
            path.display()
        )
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
                .map(|s| (s.name.clone(), s.kind.label(), s.folded))
                .collect();
        }
    }
    Ok(Found {
        address,
        offset,
        sources,
        names,
    })
}

/// What each source of `maps` has at `address`.
fn labels(maps: &Maps, address: u64, in_file: bool) -> Vec<(Source, String, u64, u64)> {
    maps.sources
        .iter()
        .filter_map(|(source, map)| {
            let map = if in_file { &map.file } else { &map.vm };
            let e = map.get(address)?;
            Some((
                *source,
                maps.labels.name(e.label).to_string(),
                e.start,
                e.end,
            ))
        })
        .collect()
}

impl Found {
    fn text(&self) -> String {
        let mut out = match self.offset {
            Some(offset) if offset != self.address => {
                format!("{:#x} ({offset:#x} in the file):\n", self.address)
            }
            _ => format!("{:#x}:\n", self.address),
        };
        for (source, label, start, end) in &self.sources {
            let _ = writeln!(
                out,
                "  {:<13} {label}  [{start:#x}, {end:#x})",
                source.name()
            );
        }
        // (The symbols source has one of them.)
        if self.names.len() > 1 {
            let _ = writeln!(out, "  every name of the symbol:");
            for (name, kind, folded) in &self.names {
                let folded = if *folded { ", folded" } else { "" };
                let _ = writeln!(out, "    {name}  ({kind}{folded})");
            }
        }
        out
    }

    fn json(&self) -> Value {
        let sources: Map<String, Value> = self
            .sources
            .iter()
            .map(|(source, label, start, end)| {
                let v = json!({
                    "label": label,
                    "start": format!("{start:#x}"),
                    "end": format!("{end:#x}"),
                });
                (source.name().to_string(), v)
            })
            .collect();
        let names = self
            .names
            .iter()
            .map(|(name, kind, folded)| json!({ "name": name, "kind": kind, "folded": folded }));
        json!({
            "address": format!("{:#x}", self.address),
            // (Where the sources begin and end is in the file, if it is
            // given.)
            "offset": self.offset.map(|o| format!("{o:#x}")),
            "sources": sources,
            "symbols": names.collect::<Vec<_>>(),
        })
    }
}
