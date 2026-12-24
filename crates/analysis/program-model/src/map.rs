//! A size model and symbols from an image and its linker map, for images
//! without a PDB (or whose PDB is lost or stripped).
//!
//! The map gives the COFF groups, and every public and static symbol with
//! its address and object: each symbol is taken to run to the next one in
//! its group (or the group's end), and to belong to its object, and that
//! object to its library. That is coarser than a PDB's contributions (a
//! function's unnamed data, string literals, and padding go to the symbol
//! before them) but needs nothing but the map. What the image
//! itself describes (exception data, imports, resources, ...) is as it is with
//! a PDB.

use turbonop_hash::{Map as HashMap, Set as HashSet};

use turbonop_coff::section_characteristics as sc;
use turbonop_core::{Error, ErrorKind, Result};
use turbonop_debuginfo::{Compiland, Contribution, Group as DebugGroup};
use turbonop_image::AnyImage;
use turbonop_linkmap::{LinkMap, MapSource};

use crate::builder::{Identity, Origins};
use crate::pe::PeImage;
use crate::structures::Structures;
use crate::symbols::{Symbol, SymbolKind};
use crate::{Model, Size};

/// The compiland a map symbol belongs to: `(name, library)` as
/// [`Compiland`]s name them (an object given to the linker directly is its
/// own library).
fn compiland_of(source: &MapSource) -> (String, String) {
    match source {
        MapSource::Object {
            library: Some(lib),
            object,
        } => {
            let lib = if lib.to_ascii_lowercase().ends_with(".lib") {
                lib.clone()
            } else {
                format!("{lib}.lib")
            };
            (object.clone(), lib)
        }
        MapSource::Object {
            library: None,
            object,
        } => (object.clone(), object.clone()),
        MapSource::Special(s) => (s.clone(), String::new()),
    }
}

/// What `map` says of where the bytes of `image` are from, and its symbols
/// with their sizes in memory.
fn origins(image: &PeImage, map: &LinkMap) -> (Origins, Vec<Symbol>) {
    let mut origins = Origins {
        groups: Vec::new(),
        compilands: Vec::new(),
        contributions: Vec::new(),
        identity: Identity::ByName,
    };
    let section_rva = |section: u16| -> Option<u64> {
        let s = image.sections.get(usize::from(section).checked_sub(1)?)?;
        Some(s.addr)
    };
    // Groups, at RVAs.
    for g in &map.groups {
        let Some(base) = section_rva(g.section) else {
            continue;
        };
        let section = &image.sections[usize::from(g.section) - 1];
        let characteristics = if g.name.starts_with(".bss") {
            sc::CNT_UNINITIALIZED_DATA | sc::MEM_READ | sc::MEM_WRITE
        } else {
            section.characteristics
        };
        origins.groups.push(DebugGroup {
            name: g.name.clone(),
            addr: base.saturating_add(u64::from(g.offset)),
            size: u64::from(g.length),
            characteristics,
        });
    }
    let mut groups: Vec<&DebugGroup> = origins.groups.iter().filter(|g| g.size > 0).collect();
    groups.sort_by_key(|g| g.addr);
    let group_at = |rva: u64| -> Option<&DebugGroup> {
        let i = groups.partition_point(|g| g.addr <= rva);
        let g = *groups.get(i.checked_sub(1)?)?;
        (rva < g.addr.saturating_add(g.size)).then_some(g)
    };
    // Symbols at RVAs, by address (aliases: the first listed).
    let mut located: Vec<(u64, usize)> = map
        .symbols
        .iter()
        .enumerate()
        .filter(|(_, s)| s.section != 0)
        .filter_map(|(i, s)| Some((section_rva(s.section)? + u64::from(s.offset), i)))
        .collect();
    located.sort();
    located.dedup_by_key(|l| l.0);
    let mut compilands: HashMap<(String, String), u32> = HashMap::default();
    let mut symbols = Vec::new();
    let mut demangler = turbonop_demangle::msvc::Demangler::default();
    for (k, &(rva, i)) in located.iter().enumerate() {
        let Some(group) = group_at(rva) else { continue };
        let group_end = group.addr.saturating_add(group.size);
        let end = located.get(k + 1).map_or(group_end, |n| n.0.min(group_end));
        if end <= rva {
            continue;
        }
        let s = &map.symbols[i];
        let key = compiland_of(&s.source);
        let next = u32::try_from(compilands.len()).unwrap_or(u32::MAX);
        let compiland = *compilands.entry(key.clone()).or_insert_with(|| {
            origins.compilands.push(Compiland {
                name: key.0.clone(),
                library: key.1.clone(),
            });
            next
        });
        origins.contributions.push(Contribution {
            addr: rva,
            size: end - rva,
            compiland,
            characteristics: group.characteristics,
        });
        let len = end - rva;
        let name = if s.name.starts_with('?') {
            demangler
                .demangle(&s.name, turbonop_demangle::msvc::flags::NO_PTR64)
                .unwrap_or_else(|| s.name.clone())
        } else {
            turbonop_demangle::swift::demangle(&s.name).unwrap_or_else(|| s.name.clone())
        };
        symbols.push(Symbol {
            addr: rva,
            // (How much is in the file, the model says.)
            size: Size::new(len, len),
            kind: if s.function {
                SymbolKind::Function
            } else {
                SymbolKind::Data
            },
            folded: false,
            name,
            compiland: Some(compiland),
            file_static: false,
        });
    }
    (origins, symbols)
}

/// The size model of an image from its map, and the map's symbols.
pub fn model(image: &AnyImage<'_>, map: &LinkMap) -> Result<(Model, Vec<Symbol>)> {
    if image.coff().is_none() {
        return Err(Error::new(ErrorKind::Unsupported, 0, "not a PE image"));
    }
    let laid_out = PeImage::read(image)?;
    let (origins, mut symbols) = origins(&laid_out, map);
    let model = crate::builder::build(laid_out.layout(&origins.groups), &origins);
    if let Some(pe) = image.pe() {
        let names = symbols.iter().map(|s| (s.name.as_str(), s.addr));
        let handlers = crate::structures::handlers(pe, names, false);
        symbols = Structures::scan(pe, handlers).among(symbols);
    }
    // A map names exception data too (`$unwind$main`): what the image
    // describes there is said once, its way. And a map's symbol runs to the
    // next, but not over what the image describes.
    let is_maps = |s: &Symbol| matches!(s.kind, SymbolKind::Function | SymbolKind::Data);
    let described: HashSet<u64> = symbols
        .iter()
        .filter(|s| !is_maps(s))
        .map(|s| s.addr)
        .collect();
    symbols.retain(|s| !is_maps(s) || !described.contains(&s.addr));
    let starts: Vec<u64> = symbols.iter().map(|s| s.addr).collect();
    for (i, s) in symbols.iter_mut().enumerate() {
        if !is_maps(s) {
            continue;
        }
        let after = i + starts[i..].partition_point(|&a| a <= s.addr);
        let room = starts.get(after).map_or(u64::MAX, |next| next - s.addr);
        let len = s.size.vm.min(room);
        s.size = model.size_of(s.addr, len).unwrap_or(Size::new(len, len));
    }
    Ok((model, symbols))
}
