//! What each byte of an image is, by each data source (section, symbol,
//! compiland, library, ...): from the image, its debug information, and the
//! linker's or WebAssembly's map given for it.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use turbonop_debuginfo::DebugInfo;
pub use turbonop_debuginfo::bytecode_backend::Charge;
use turbonop_debuginfo::bytecode_backend::{BytecodeInfo, Shares};
use turbonop_image::{AnyImage, BytecodeKind, ImageView as _};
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
    /// Static libraries it may have been linked with, if given (see
    /// [`Opened::with_archives`]).
    pub archives: &'a [PathBuf],
}

impl<'a> Files<'a> {
    /// The image alone: its debug information is found, if it can be.
    pub fn of(image: &'a Path) -> Self {
        Self {
            image,
            debug: None,
            map: None,
            debug_file: None,
            archives: &[],
        }
    }
}

/// What of an image is counted, and as whose.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counting {
    /// Whether it is to be as if stripped (see [`turbonop_size::strip`]).
    pub stripped: bool,
    /// Whose the constants, strings, and ids of a file of bytecode are (of
    /// any other file, nothing).
    pub constants: Charge,
}

/// What each of `sources` says of every byte of an image (or an object or
/// library), counted as `counting` says: kept in memory, if what is built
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
    counting: Counting,
    slice: SliceChoice,
) -> Result<Arc<Maps>, Error> {
    let path = files.image;
    let all: Vec<&Path> = [Some(path), files.debug, files.map, files.debug_file]
        .into_iter()
        .flatten()
        .chain(files.archives.iter().map(PathBuf::as_path))
        .collect();
    let what = format!(
        "size maps {sources:?} {:?} pdb={} map={} debug={} archives={}",
        counting.constants,
        files.debug.is_some(),
        files.map.is_some(),
        files.debug_file.is_some(),
        files.archives.len()
    );
    if counting.stripped {
        // (The whole file's maps, kept too, less what a strip removes.)
        return cache::remember(&all, slice, &format!("{what} stripped"), || {
            let whole = Counting {
                stripped: false,
                ..counting
            };
            let whole = maps_of(files, sources, whole, slice)?;
            let data = turbonop_member::open(path).map_err(Error::io(path))?;
            let mut maps = Arc::unwrap_or_clone(whole);
            maps.strip(&turbonop_size::strip::ranges(&data));
            Ok(maps)
        });
    }
    cache::remember(&all, slice, &what, || match counting.constants {
        Charge::ToTables => build(files, sources, slice),
        Charge::ToUsers => by_use(files, sources, slice),
    })
}

/// [`build`], of a file of bytecode whose constants, strings, and ids are
/// charged to what uses them.
fn by_use(files: &Files<'_>, sources: &[Source], slice: SliceChoice) -> Result<Maps, Error> {
    let path = files.image;
    let data = turbonop_member::open(path).map_err(Error::io(path))?;
    if BytecodeKind::of(&data).is_none() {
        return build(files, sources, slice);
    }
    let info = BytecodeInfo::parse(&data).map_err(Error::format(path))?;
    let info = info.charging(Charge::ToUsers);
    let mut note = format!(
        "{}: a constant, string, or id that one class, method, or field alone uses is counted as \
         its, not as its table's",
        path.display()
    );
    let unknown = &info.contents().uncharged;
    if let Some(first) = unknown.first() {
        let more = match unknown.len() - 1 {
            0 => String::new(),
            more => format!(", and {more} more"),
        };
        note += &format!("; but what uses each isn't known of {first}{more}");
    }
    let image = AnyImage::parse_with(&data, slice).map_err(Error::format(path))?;
    let debug = DebugInfo::Bytecode(Box::new(info));
    let model =
        turbonop_program_model::model::model(&image, &debug).map_err(Error::format(path))?;
    let symbols = turbonop_program_model::symbols::build(&image, &debug, &model);
    let symbols = symbols.map_err(Error::format(path))?;
    let lines = debug.source_lines().map_err(Error::format(path))?;
    let file_name = path.display().to_string();
    let inputs = sources::Inputs {
        model: Some(&model),
        symbols: Some(&symbols),
        file_name: &file_name,
        lines: Some(&lines),
        crates: None,
        linkage: None,
    };
    let mut maps = sources::maps(&image, inputs, sources);
    maps.notes.push(note);
    Ok(maps)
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
    let Ok(data) = turbonop_member::open(path) else {
        return Crates::default();
    };
    AnyImage::parse_with(&data, slice)
        .map(|image| Crates::read(&image, None))
        .unwrap_or_default()
}

/// What is to be said of the libraries of the image of `files` (see
/// [`turbonop_program_model::libraries::note`]): nothing, if its linker's map
/// is given, or it isn't a linked image.
pub fn libraries_note(files: &Files<'_>, slice: SliceChoice) -> Option<String> {
    if files.map.is_some() {
        return None;
    }
    let debug = files.debug_file.or(files.debug);
    let opened = Opened::open_or_infer(files.image, debug, slice)
        .or_else(|_| Opened::open_or_infer(files.image, None, slice))
        .ok()?
        .with_archives(files.archives)
        .ok()?;
    let program = opened.program().ok()?;
    let linked = program.image.kind() == turbonop_image::FileType::Linked;
    let managed = program.debug.clr().is_some() || program.image.bytecode().is_some();
    if !linked || managed {
        return None;
    }
    let model = program.model().ok()?;
    turbonop_program_model::libraries::note(&model.libraries_known(), program.image.format())
}

/// What is to be said of the sizes `sources` give of the parts of a file of
/// bytecode's classes, of its classes, or of LLVM bitcode, if anything is:
/// that they are shares of what was compressed, that bitcode's are its
/// IR's, and what couldn't be read.
pub fn shares_note(files: &Files<'_>, sources: &[Source], slice: SliceChoice) -> Option<String> {
    let of_members =
        |s: &Source| s.is_symbols() || matches!(s, Source::Inlines | Source::SourceFiles);
    // (These are what they are, but for classes that are in something
    // compressed whole.)
    let of_classes = |s: &Source| {
        matches!(
            s,
            Source::CompileUnits | Source::ArMembers | Source::Libraries | Source::Crates
        )
    };
    let with_members = sources.iter().any(of_members);
    if !with_members && !sources.iter().any(of_classes) {
        return None;
    }
    let data = turbonop_member::open(files.image).ok()?;
    if turbonop_image::BytecodeKind::of(&data).is_none() && !turbonop_image::is_bitcode(&data) {
        return None;
    }
    let opened = Opened::open_with(files.image, None, slice).ok()?;
    if !with_members {
        let debug = opened.debug.parse(slice).ok()?;
        if debug.bytecode()?.shares() != Shares::Classes {
            return None;
        }
    }
    let notes = opened.sizes_note().into_iter().chain(opened.unread());
    let notes: Vec<String> = notes.collect();
    (!notes.is_empty()).then(|| notes.join("\n"))
}

/// Labels `maps`' `libraries` of an ELF, Mach-O, or WebAssembly file without
/// its linker's map: an archive's bytes are its own, an object's in none, and
/// an image's as it and its debug information say (see
/// [`turbonop_program_model::libraries`]).
///
/// # Errors
///
/// If the archives given aren't ones it can have been linked with.
fn label_libraries(
    maps: &mut Maps,
    files: &Files<'_>,
    sources: &[Source],
    slice: SliceChoice,
) -> Result<(), Error> {
    if files.map.is_some() || !sources.contains(&Source::Libraries) {
        return Ok(());
    }
    let path = files.image;
    let Ok(data) = turbonop_member::open(path) else {
        return Ok(());
    };
    let whole = if turbonop_archive::Archive::is_archive(&data) {
        path.display().to_string()
    } else {
        // (What is given for a module may be its source map.)
        let debug = files.debug_file.or(files.debug);
        let Ok(opened) = Opened::open_or_infer(path, debug, slice)
            .or_else(|_| Opened::open_or_infer(path, None, slice))
        else {
            return Ok(());
        };
        let opened = opened.with_archives(files.archives)?;
        let Ok(program) = opened.program() else {
            return Ok(());
        };
        if program.image.kind() == turbonop_image::FileType::Linked {
            if let Ok(model) = program.model() {
                let offset = |a| program.image.address_to_offset(a);
                let module = program.image.wasm().is_some();
                sources::apply_libraries(maps, model, module.then_some(&offset));
            }
            return Ok(());
        }
        turbonop_program_model::libraries::NO_LIBRARY.to_string()
    };
    let label = maps.labels.intern(&whole);
    for (source, map) in &mut maps.sources {
        if *source == Source::Libraries {
            let mut all = turbonop_size::rangemap::DualMap::default();
            all.fill_from(&maps.base, |_| label);
            *map = all;
        }
    }
    Ok(())
}

fn build(files: &Files<'_>, sources: &[Source], slice: SliceChoice) -> Result<Maps, Error> {
    let Files {
        image: path,
        debug,
        map,
        debug_file,
        archives,
    } = *files;
    let image_map = turbonop_member::open(path).map_err(Error::io(path))?;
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
        label_libraries(&mut maps, files, sources, slice)?;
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
        label_libraries(&mut maps, files, sources, slice)?;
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
        label_libraries(&mut maps, files, sources, slice)?;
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
    // (A mixed image's PDB has more: it is as a native one's.)
    let is_native = || {
        turbonop_program_model::clr::is_mixed(&image)
            && Opened::open_or_infer(path, debug, slice)
                .is_ok_and(|o| matches!(o.debug_info(), Ok(DebugInfo::Pdb(_))))
    };
    if map.is_none() && turbonop_program_model::clr::is_managed(&image_map) && !is_native() {
        let (model, syms) =
            turbonop_program_model::clr::model(&image).map_err(Error::format(path))?;
        // (Its source files and lines, only its PDB says.)
        let of_lines = |s: &Source| matches!(s, Source::SourceFiles | Source::Inlines);
        let lines = match sources.iter().any(of_lines) {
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
        // (Nor can the libraries, unless archives show them.)
        let opened = if symbols || !archives.is_empty() {
            Opened::open_or_infer(path, debug, slice)?
        } else {
            Opened::open_with(path, debug, slice)?
        }
        .with_archives(archives)?;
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
        // labeled): of the code where it was written, inlined or not.
        let lines = if sources
            .iter()
            .any(|s| matches!(s, Source::SourceFiles | Source::Inlines))
        {
            program.debug.innermost_source_lines().ok()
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
    let data = turbonop_member::open(image).ok()?;
    let module = turbonop_wasm::Module::parse(&data).ok()?;
    let url = String::from_utf8_lossy(module.source_mapping_url()?).into_owned();
    maps.iter()
        .find(|(id, _)| *id == url)
        .map(|(_, p)| p.clone())
}

/// The debug file at `path`, mapped.
fn debug_map(path: Option<&Path>) -> Result<Option<Mmap>, Error> {
    path.map(|p| turbonop_member::open(p).map_err(Error::io(p)))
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
