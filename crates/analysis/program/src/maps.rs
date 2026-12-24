//! What each byte of an image is, by each data source (section, symbol,
//! compiland, library, ...): from the image, its debug information, and the
//! linker's or WebAssembly's map given for it.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use turbonop_image::AnyImage;
use turbonop_linkmap::LinkMap;
use turbonop_macho::SliceChoice;
use turbonop_mmap::Mmap;
use turbonop_program_model::Model;
use turbonop_program_model::linkage::LinkageNames;
use turbonop_program_model::symbols::Symbol;
use turbonop_size::crates::Crates;
use turbonop_size::sources::{self, Maps, Source};

use crate::{Error, Opened, cache, find_debug};

/// The files of one image: it, and what was given for it.
#[derive(Clone, Copy, Debug)]
pub struct Files<'a> {
    /// The image, object, or library.
    pub image: &'a Path,
    /// Its debug information, if given: a PDB, or a file with its DWARF.
    pub debug: Option<&'a Path>,
    /// Its linker's map, if given.
    pub map: Option<&'a Path>,
    /// A separate debug file, or a source map, if given (before `debug`,
    /// for an image that isn't PE).
    pub debug_file: Option<&'a Path>,
}

impl<'a> Files<'a> {
    /// The image alone: its debug information is found, if it can be.
    pub fn of(image: &'a Path) -> Self {
        Self {
            image,
            debug: None,
            map: None,
            debug_file: None,
        }
    }
}

/// What each of `sources` says of every byte of an image (or an object or
/// library), as if stripped if `stripped`: kept in memory, if what is built
/// is (see [`cache`]), until the files change. (A PDB found, not given, is
/// the image's: the image changes when it is relinked.)
///
/// # Errors
///
/// A file that can't be read, or isn't what it is given as; an image whose
/// debug information a source needs, and isn't found.
pub fn maps_of(
    files: &Files<'_>,
    sources: &[Source],
    stripped: bool,
    slice: SliceChoice,
) -> Result<Arc<Maps>, Error> {
    let path = files.image;
    let all: Vec<&Path> = [Some(path), files.debug, files.map, files.debug_file]
        .into_iter()
        .flatten()
        .collect();
    let what = format!(
        "size maps {sources:?} pdb={} map={} debug={}",
        files.debug.is_some(),
        files.map.is_some(),
        files.debug_file.is_some()
    );
    if stripped {
        // (The whole file's maps, kept too, less what a strip removes.)
        return cache::remember(&all, slice, &format!("{what} stripped"), || {
            let whole = maps_of(files, sources, false, slice)?;
            let data = Mmap::open(path).map_err(Error::io(path))?;
            let mut maps = Arc::unwrap_or_clone(whole);
            maps.strip(&turbonop_size::strip::ranges(&data));
            Ok(maps)
        });
    }
    cache::remember(&all, slice, &what, || build(files, sources, slice))
}

/// The crates of the image at `path`, for the sources that ask for them.
fn crates_of(path: &Path, debug: Option<&Path>, sources: &[Source], slice: SliceChoice) -> Crates {
    if sources.iter().any(|s| s.is_crates()) {
        crates(path, debug, slice)
    } else {
        Crates::default()
    }
}

/// The Rust crates of the image at `path`: from its debug information, if
/// any is found, and its symbols.
pub fn crates(path: &Path, debug: Option<&Path>, slice: SliceChoice) -> Crates {
    if let Ok(opened) = Opened::open_with(path, debug, slice)
        && let Ok(program) = opened.program()
    {
        return Crates::read(&program.image, Some(&program.debug));
    }
    let Ok(data) = Mmap::open(path) else {
        return Crates::default();
    };
    AnyImage::parse_with(&data, slice)
        .map(|image| Crates::read(&image, None))
        .unwrap_or_default()
}

fn build(files: &Files<'_>, sources: &[Source], slice: SliceChoice) -> Result<Maps, Error> {
    let Files {
        image: path,
        debug,
        map,
        debug_file,
    } = *files;
    let image_map = Mmap::open(path).map_err(Error::io(path))?;
    // (-pdb and -debug name an ELF, Mach-O, or WebAssembly file's DWARF
    // too, as -debug-file does.)
    let debug_file = debug_file.or(debug);
    // The input as given, as bloaty names it (inputfiles, and armembers
    // outside an archive).
    let file_name = path.display().to_string();
    // WebAssembly modules: bloaty's sources for them.
    if turbonop_size::wasm::is_wasm_input(&image_map) {
        let source_map = if sources
            .iter()
            .any(|s| matches!(s, Source::CompileUnits | Source::Inlines))
        {
            wasm_source_map(path, &image_map, debug_file)?
        } else {
            None
        };
        let mut maps = turbonop_size::wasm::maps_with_source_map(
            &image_map,
            &file_name,
            sources,
            source_map.as_ref(),
            &crates_of(path, debug_file, sources, slice),
        )
        .map_err(Error::format(path))?;
        unix_map(&mut maps, map)?;
        return Ok(maps);
    }
    // Mach-O and universal files: bloaty's Mach-O sources.
    if turbonop_size::macho::is_macho_input(&image_map) {
        let debug = match debug_file {
            Some(_) => debug_map(debug_file)?,
            None => found_debug(path, &image_map, slice),
        };
        let mut maps = turbonop_size::macho::maps_with_debug(
            &image_map,
            &file_name,
            sources,
            debug.as_deref(),
            &crates_of(path, debug_file, sources, slice),
            slice,
        )
        .map_err(Error::format(path))?;
        // (Without a linker's map, a debug map's archives are the
        // libraries.)
        if map.is_none()
            && sources.contains(&Source::Libraries)
            && let Ok(opened) = Opened::open_with(path, debug_file, slice)
            && opened.is_debug_map()
            && let Ok(program) = opened.program()
            && let Ok(model) = program.model()
        {
            sources::apply_libraries(&mut maps, model);
        }
        unix_map(&mut maps, map)?;
        return Ok(maps);
    }
    // ELF files and archives of them: bloaty's ELF sources.
    if turbonop_size::elf::is_elf_input(&image_map) {
        let debug = match debug_file {
            Some(_) => debug_map(debug_file)?,
            None => found_debug(path, &image_map, slice),
        };
        let mut maps = turbonop_size::elf::maps_with_debug(
            &image_map,
            &file_name,
            sources,
            debug.as_deref(),
            &crates_of(path, debug_file, sources, slice),
        )
        .map_err(Error::format(path))?;
        unix_map(&mut maps, map)?;
        return Ok(maps);
    }
    // Objects, import objects, and libraries have no PDB to read.
    if turbonop_size::objects::is_input(&image_map) {
        let maps = turbonop_size::objects::maps(&image_map, &file_name, sources)
            .map_err(Error::format(path))?;
        return Ok(maps);
    }
    let image = AnyImage::parse_with(&image_map, slice).map_err(Error::format(path))?;
    // A managed (.NET) image without a map: its model and symbols from its
    // CLI metadata (types as compilands, namespaces as libraries).
    if map.is_none() && turbonop_program_model::clr::is_managed(&image_map) {
        let (model, syms) =
            turbonop_program_model::clr::model(&image).map_err(Error::format(path))?;
        // (Its source files, only its PDB says.)
        let lines = match sources.contains(&Source::SourceFiles) {
            true => {
                let opened = Opened::open_with(path, debug, slice)?;
                opened.debug_info()?.source_lines().ok()
            }
            false => None,
        };
        let inputs = sources::Inputs {
            model: Some(&model),
            symbols: Some(&syms),
            file_name: &file_name,
            lines: lines.as_ref(),
            crates: None,
            linkage: None,
        };
        return Ok(sources::maps(&image, inputs, sources));
    }
    let raw = sources.contains(&Source::RawSymbols);
    let maps = if let Some(map) = map {
        let read = link_map(map)?;
        let (model, syms) =
            turbonop_program_model::map::model(&image, &read).map_err(Error::format(map))?;
        let linkage = raw.then(|| LinkageNames::of_map(&image, &read));
        let inputs = sources::Inputs {
            model: Some(&model),
            symbols: Some(&syms),
            file_name: &file_name,
            lines: None,
            crates: None,
            linkage: linkage.as_ref(),
        };
        sources::maps(&image, inputs, sources)
    } else if sources.iter().any(|s| s.needs_debug_info()) {
        // (Symbols can be had without; what they came from can't.)
        let symbols = sources
            .iter()
            .all(|s| s.is_symbols() || !s.needs_debug_info());
        let opened = if symbols {
            Opened::open_or_infer(path, debug, slice)?
        } else {
            Opened::open_with(path, debug, slice)?
        };
        let program = opened.program()?;
        let model = program.model()?;
        let of_crates = sources.iter().any(|s| s.is_crates());
        let crates = of_crates.then(|| Crates::read(&program.image, Some(&program.debug)));
        let syms: &[Symbol] = if of_crates || sources.iter().any(|s| s.is_symbols()) {
            program.symbols()?
        } else {
            &[]
        };
        let linkage = raw.then(|| LinkageNames::read(&program.image, &program.debug));
        // The line tables, for the source files and lines (absent: none
        // labeled).
        let lines = if sources
            .iter()
            .any(|s| matches!(s, Source::SourceFiles | Source::Inlines))
        {
            program.debug.source_lines().ok()
        } else {
            None
        };
        let inputs = sources::Inputs {
            model: Some(model),
            symbols: Some(syms),
            file_name: &file_name,
            lines: lines.as_ref(),
            crates: crates.as_ref(),
            linkage: linkage.as_ref(),
        };
        let mut maps = sources::maps(&image, inputs, sources);
        maps.inferred = opened.missing_debug().is_some();
        maps.refused = opened.missing_debug().and_then(crate::Error::refused);
        // (Freeing the program's symbols and types takes longer than
        // building the maps from them did.)
        crate::dispose(lines);
        crate::dispose(program);
        crate::dispose(opened);
        maps
    } else {
        let inputs = sources::Inputs {
            model: None,
            symbols: None,
            file_name: &file_name,
            lines: None,
            crates: None,
            linkage: None,
        };
        sources::maps(&image, inputs, sources)
    };
    Ok(maps)
}

/// A WebAssembly module's source map: the one at `explicit`, or else the
/// one its `sourceMappingURL` names, if that is a file beside the module.
fn wasm_source_map(
    module_path: &Path,
    module: &[u8],
    explicit: Option<&Path>,
) -> Result<Option<turbonop_size::sourcemap::SourceMap>, Error> {
    let path = match explicit {
        Some(p) => p.to_path_buf(),
        None => {
            let Some(url) = turbonop_wasm::Module::parse(module)
                .ok()
                .and_then(|m| m.source_mapping_url())
            else {
                return Ok(None);
            };
            let url = String::from_utf8_lossy(url);
            let url = url.strip_prefix("file://").unwrap_or(&url);
            if url.contains("://") {
                return Ok(None);
            }
            // (Named by the module: only beside it, or below; -source-map
            // gives any other.)
            let named = Path::new(url);
            if named.components().any(|c| {
                !matches!(
                    c,
                    std::path::Component::Normal(_) | std::path::Component::CurDir
                )
            }) {
                return Ok(None);
            }
            let p = module_path.parent().unwrap_or(Path::new("")).join(url);
            // (Named by the module: a share or device isn't asked about.)
            if !turbonop_mmap::is_local_path(&p) || !p.is_file() {
                return Ok(None);
            }
            p
        }
    };
    let text = std::fs::read(&path).map_err(Error::io(&path))?;
    turbonop_size::sourcemap::parse(&text)
        .map(Some)
        .map_err(|why| Error::not_a_map(&path, why))
}

/// Of `maps`, each a WebAssembly module's ID and its source map, the one
/// for the module at `image`: whose ID is its path as given, or its
/// `sourceMappingURL`.
pub fn source_map_for(image: &Path, maps: &[(String, PathBuf)]) -> Option<PathBuf> {
    if maps.is_empty() {
        return None;
    }
    let given = image.to_string_lossy();
    if let Some((_, p)) = maps.iter().find(|(id, _)| *id == given) {
        return Some(p.clone());
    }
    let data = Mmap::open(image).ok()?;
    let module = turbonop_wasm::Module::parse(&data).ok()?;
    let url = String::from_utf8_lossy(module.source_mapping_url()?).into_owned();
    maps.iter()
        .find(|(id, _)| *id == url)
        .map(|(_, p)| p.clone())
}

/// The debug file at `path`, mapped.
fn debug_map(path: Option<&Path>) -> Result<Option<Mmap>, Error> {
    path.map(|p| Mmap::open(p).map_err(Error::io(p)))
        .transpose()
}

/// With a Unix linker's map (`-map`: lld's, GNU ld's, gold's, mold's,
/// ld64's), `maps`'
/// `compileunits` and `libraries` from it (see `turbonop_size::unixmap`).
fn unix_map(maps: &mut Maps, map: Option<&Path>) -> Result<(), Error> {
    let Some(path) = map else { return Ok(()) };
    let text = std::fs::read(path).map_err(Error::io(path))?;
    let link = turbonop_linkmap::unix::parse(&String::from_utf8_lossy(&text)).ok_or_else(|| {
        Error::not_a_map(
            path,
            "not a linker map (lld's, GNU ld's, gold's, mold's, or ld64's)",
        )
    })?;
    turbonop_size::unixmap::apply(maps, &link);
    Ok(())
}

/// The separate debug file of the ELF or Mach-O image at `path`, found
/// as every command finds it (see `turbonop_program::find_debug`): none
/// if the image has its own DWARF, or none is found (its symbol table
/// then serves).
fn found_debug(path: &Path, data: &[u8], slice: SliceChoice) -> Option<Mmap> {
    let image = AnyImage::parse_with(data, slice).ok()?;
    let (found, map) = find_debug(path, &image, None, slice).ok()?;
    (found != path).then_some(map)
}

/// A PE image's model and symbols from its linker's map.
///
/// # Errors
///
/// A map that can't be read, or isn't one, or isn't of the image.
pub fn model_of_map(image: &AnyImage<'_>, map_path: &Path) -> Result<(Model, Vec<Symbol>), Error> {
    let map = link_map(map_path)?;
    turbonop_program_model::map::model(image, &map).map_err(Error::format(map_path))
}

/// The Microsoft-style linker's map at `path`.
fn link_map(path: &Path) -> Result<LinkMap, Error> {
    let text = std::fs::read(path).map_err(Error::io(path))?;
    let map = turbonop_linkmap::parse(&String::from_utf8_lossy(&text));
    if map.groups.is_empty() {
        return Err(Error::not_a_map(path, "not a linker map (no COFF groups)"));
    }
    Ok(map)
}
