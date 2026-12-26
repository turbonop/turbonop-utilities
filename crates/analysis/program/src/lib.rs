//! A program, loaded once for every analysis and every front end (the
//! command line, the MCP server, the editor): its image (PE, ELF, Mach-O,
//! or WebAssembly), the debug information that matches it (a PDB found as
//! the linker recorded it or beside it; DWARF in the image itself, or in a
//! separate file its build ID, debug link, or UUID names), and, built when
//! first asked for and kept, its model of sections, groups, and
//! compilands, and its symbols (and kept, see [`cache`]).
//!
//! ```no_run
//! # fn f(path: &std::path::Path) -> Result<(), turbonop_program::Error> {
//! let opened = turbonop_program::Opened::open(path, None)?;
//! let program = opened.program()?;
//! let symbols = program.symbols()?;
//! # Ok(())
//! # }
//! ```
//!
//! [`Opened`] owns the files (memory-mapped); a [`Program`] borrows them.

#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

pub mod addresses;
mod archives;
pub mod cache;
pub mod classes;
pub mod data;
mod debug_files;
mod error;
mod inlined_names;
pub mod locate;
pub mod maps;
mod static_library;
pub mod variables;
pub mod vtables;

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

pub use debug_files::{
    DebugFile, add_splits, debug_map_paths, find_debug, find_debug_file, open_splits,
};
use debug_files::{MapObject, managed_pe, open_debug_map, type_server};
pub use error::Error;
use turbonop_clr::CliImage;
use turbonop_debuginfo::bytecode_backend::Shares;
use turbonop_debuginfo::clr_backend::{self, ClrInfo};
use turbonop_debuginfo::{DebugInfo, InlineSites, SourceLines};
use turbonop_image::{AnyImage, ImageView};
use turbonop_macho::SliceChoice;
use turbonop_mmap::Mmap;
use turbonop_program_model::native_aot;
use turbonop_program_model::symbols::{self, Symbol, SymbolKind};
use turbonop_program_model::{Model, model};
use turbonop_references::fingerprint::{self, Fingerprints};
use turbonop_references::xref::{self, Xref};
/// Where debug information is asked for, when it is.
pub use turbonop_symbol_server as server;

/// The source lines `debug` gives the code of `files` (an image, then its
/// debug files): kept (see [`cache`]), or read.
///
/// # Errors
///
/// If the debug information is damaged.
pub fn source_lines(
    debug: &DebugInfo<'_>,
    files: &[&Path],
    slice: SliceChoice,
) -> Result<Arc<SourceLines>, turbonop_core::Error> {
    cache::remember(files, slice, "source lines", || debug.source_lines())
}

/// What to say of the image at `path` when it is analyzed without debug
/// information ([`Opened::open_or_infer`]); `refused`, what was found that
/// didn't do ([`Error::refused`]).
pub fn inferred_note(path: &Path, refused: Option<&str>) -> String {
    let refused = refused.map_or_else(String::new, |r| format!(", but {r}"));
    format!(
        "{}: no debug information found{refused}: its functions and data are what its symbols, exports, unwind data, and calls show, sub_<address> where nothing names one (--debug gives it)",
        path.display()
    )
}

/// What of a mixed image (C++/CLI's) is asked for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Half {
    /// All of it, as its PDB has it.
    Whole,
    /// Its IL, as its metadata has it.
    Managed,
}

/// An image and its debug information, opened (memory-mapped).
pub struct Opened {
    path: PathBuf,
    data: Mmap,
    debug_path: PathBuf,
    debug: DebugFile,
    /// Split DWARF files.
    splits: Vec<(PathBuf, Mmap)>,
    /// The object files of a Mach-O image's debug map, when its DWARF is
    /// read from them (no dSYM found).
    objects: Vec<MapObject>,
    /// The PDBs made of a static library's objects' CodeView, by their
    /// numbers.
    member_pdbs: Vec<Option<Mmap>>,
    /// A universal file's image: the one chosen.
    slice: SliceChoice,
    /// Why there is no debug information, if there is none
    /// ([`Opened::open_or_infer`]).
    missing: Option<Error>,
    /// An object's bytes with its relocations applied
    /// ([`AnyImage::placed_file`]), once asked for.
    placed: OnceLock<Option<Vec<u8>>>,
    /// The archives given that it may have been linked with.
    archives: Vec<archives::Given>,
}

/// The first of what couldn't be read, `unread`, and how much more there is.
fn first_unread(unread: &[String]) -> Option<String> {
    let first = unread.first()?;
    let more = match unread.len() - 1 {
        0 => String::new(),
        more => format!(" (and {more} more)"),
    };
    Some(format!("not read: {first}{more}"))
}

impl Opened {
    /// Opens the image at `path` and finds its debug information (`debug`,
    /// if given).
    ///
    /// # Errors
    ///
    /// If a file can't be read, the image isn't one, or no debug
    /// information for it is found.
    pub fn open(path: &Path, debug: Option<&Path>) -> Result<Self, Error> {
        Self::open_with(path, debug, SliceChoice::Host)
    }

    /// [`Opened::open`], of a universal file the image `slice` chooses
    /// (and of a universal dSYM, that image's).
    ///
    /// # Errors
    ///
    /// As [`Opened::open`].
    pub fn open_with(path: &Path, debug: Option<&Path>, slice: SliceChoice) -> Result<Self, Error> {
        let data = turbonop_member::open(path).map_err(Error::io(path))?;
        Self::open_mapped_with(path, data, debug, slice)
    }

    /// [`Opened::open_with`], but an image no debug information is found for
    /// is opened too: its symbols are then those the image itself has (its
    /// symbol table's, its exports), and the functions its unwind data,
    /// calls, and pointers show, named by their addresses
    /// ([`turbonop_program_model::inferred`]). [`Opened::missing_debug`] says so.
    ///
    /// # Errors
    ///
    /// If a file can't be read, the image isn't one, or the debug
    /// information given isn't its.
    pub fn open_or_infer(
        path: &Path,
        debug: Option<&Path>,
        slice: SliceChoice,
    ) -> Result<Self, Error> {
        match Self::open_with(path, debug, slice) {
            Err(missing @ Error::NoDebug { .. }) if debug.is_none() => {
                let open = || turbonop_member::open(path).map_err(Error::io(path));
                Ok(Self {
                    path: path.to_path_buf(),
                    data: open()?,
                    debug_path: path.to_path_buf(),
                    debug: DebugFile::Mapped(open()?),
                    splits: Vec::new(),
                    objects: Vec::new(),
                    member_pdbs: Vec::new(),
                    slice,
                    missing: Some(missing),
                    placed: OnceLock::new(),
                    archives: Vec::new(),
                })
            }
            opened => opened,
        }
    }

    /// This image, with the archives at `paths`, which it may have been
    /// linked with: the libraries its objects came from, where nothing else
    /// says it, are found by comparing it with them (see
    /// [`turbonop_program_model::archives`]).
    ///
    /// # Errors
    ///
    /// If it isn't linked native code, or a file can't be read, isn't a
    /// static library, or is of another instruction set.
    pub fn with_archives(mut self, paths: &[PathBuf]) -> Result<Self, Error> {
        if !paths.is_empty() {
            let image =
                AnyImage::parse_with(&self.data, self.slice).map_err(Error::format(&self.path))?;
            let given = archives::open(paths, &self.path, &image, self.slice)?;
            drop(image);
            self.archives = given;
        }
        Ok(self)
    }

    /// Why there is no debug information ([`Error::NoDebug`]), if there is
    /// none: what is known of the program is what its image shows.
    pub fn missing_debug(&self) -> Option<&Error> {
        self.missing.as_ref()
    }

    /// What names the methods and types of a .NET program compiled ahead of
    /// time that has no debug information.
    pub fn named_by_runtime(&self) -> Option<String> {
        self.missing.as_ref()?;
        let image = AnyImage::parse_with(&self.data, self.slice).ok()?;
        native_aot::is_program(&image).then(|| {
            format!(
                "{}: compiled ahead of time by .NET (Native AOT): its methods, types, and their data are named by what it keeps for its runtime",
                self.path.display()
            )
        })
    }

    /// What of a managed (.NET) image isn't known, if anything isn't: the
    /// native code of a mixed one (C++/CLI's) whose PDB isn't found.
    pub fn unread(&self) -> Option<String> {
        let image = AnyImage::parse_with(&self.data, self.slice).ok()?;
        if image.bytecode().is_some() {
            return self.unread_bytecode();
        }
        if image.bitcode().is_some() {
            return self.unread_bitcode();
        }
        if let Some(library) = image.static_library() {
            let unread = static_library::unread(library)?;
            return Some(format!("{}: {unread}", self.path.display()));
        }
        let metadata = ClrInfo::of_image(managed_pe(&image)?).ok()?;
        let cli = metadata.image()?;
        let has_pdb = matches!(self.debug_info(), Ok(DebugInfo::Pdb(_)));
        (cli.is_mixed() && !has_pdb).then(|| {
            format!(
                "{}: native and managed (.NET) code together (C++/CLI's), without its PDB: only what its .NET metadata describes is named, not its native code and data",
                self.path.display()
            )
        })
    }

    /// What is to be known of a file of bytecode's sizes: that a JAR's are
    /// shares, and what of it couldn't be read.
    fn unread_bytecode(&self) -> Option<String> {
        let debug = self.debug.parse(self.slice).ok()?;
        let info = debug.bytecode()?;
        let mut out = Vec::new();
        match info.shares() {
            Shares::None => {}
            Shares::Members => out.push(
                "a class is compressed whole: the sizes of its methods, fields, and lines are \
                 its compressed size shared out by their sizes uncompressed, not measured"
                    .to_string(),
            ),
            Shares::Classes => out.push(
                "a DEX file, a class, or an archive in this one is compressed whole: the sizes of \
                 what is in it (classes, methods, fields, lines, files) are its compressed size \
                 shared out by their sizes uncompressed, not measured"
                    .to_string(),
            ),
        }
        out.extend(first_unread(&info.contents().unread));
        let path = self.path.display();
        (!out.is_empty()).then(|| format!("{path}: {}", out.join("; ")))
    }

    /// What of a bitcode file couldn't be read.
    fn unread_bitcode(&self) -> Option<String> {
        let debug = self.debug.parse(self.slice).ok()?;
        let unread = first_unread(&debug.bitcode()?.contents().unread)?;
        Some(format!("{}: {unread}", self.path.display()))
    }

    /// What is to be known of the sizes of what is in the image, if they
    /// aren't what they seem: that LLVM bitcode's are its IR's.
    pub fn sizes_note(&self) -> Option<String> {
        turbonop_image::is_bitcode(&self.data).then(|| {
            format!(
                "{}: LLVM bitcode: sizes are what its IR takes in the file, not what its machine \
                 code will",
                self.path.display()
            )
        })
    }

    /// [`Opened::open`], of an image already read: `data`, from `path` (a
    /// file's path, or where it was fetched from; debug information is
    /// looked for beside it, and in the symbol directories and servers).
    ///
    /// # Errors
    ///
    /// As [`Opened::open`].
    pub fn open_mapped(path: &Path, data: Mmap, debug: Option<&Path>) -> Result<Self, Error> {
        Self::open_mapped_with(path, data, debug, SliceChoice::Host)
    }

    /// [`Opened::open_mapped`], of a universal file the image `slice`
    /// chooses.
    ///
    /// # Errors
    ///
    /// As [`Opened::open`].
    pub fn open_mapped_with(
        path: &Path,
        data: Mmap,
        debug: Option<&Path>,
        slice: SliceChoice,
    ) -> Result<Self, Error> {
        let image = AnyImage::parse_with(&data, slice).map_err(Error::format(path))?;
        if image.static_library().is_some() {
            drop(image);
            return Self::open_library(path, data, debug, slice);
        }
        let given = debug.is_some();
        let (debug_path, debug) = match find_debug_file(path, &image, debug, slice) {
            Ok(found) => found,
            // A Mach-O image without a dSYM: the DWARF of the objects its
            // debug map names, if any are found.
            Err(e @ Error::NoDebug { .. }) if !given => {
                let objects = open_debug_map(path, &image);
                // (.NET's programs compiled ahead of time name their own
                // methods and types.)
                let is_named = objects.is_empty() && native_aot::is_program(&image);
                if objects.is_empty() && !is_named {
                    return Err(e);
                }
                // (An image fetched into memory has no file to map again.)
                let again =
                    turbonop_member::open(path).unwrap_or_else(|_| Mmap::from(data.to_vec()));
                return Ok(Self {
                    path: path.to_path_buf(),
                    data,
                    debug_path: path.to_path_buf(),
                    debug: DebugFile::Mapped(again),
                    splits: Vec::new(),
                    objects,
                    member_pdbs: Vec::new(),
                    slice,
                    missing: is_named.then_some(e),
                    placed: OnceLock::new(),
                    archives: Vec::new(),
                });
            }
            Err(e) => return Err(e),
        };
        let splits = debug
            .parse(slice)
            .map(|d| open_splits(path, &debug_path, &d))
            .unwrap_or_default();
        Ok(Self {
            path: path.to_path_buf(),
            data,
            debug_path,
            debug,
            splits,
            objects: Vec::new(),
            member_pdbs: Vec::new(),
            slice,
            missing: None,
            placed: OnceLock::new(),
            archives: Vec::new(),
        })
    }

    /// [`Opened::open_mapped_with`], of a static library: `image`, whose
    /// bytes are `data`. Its objects have their own debug information.
    fn open_library(
        path: &Path,
        data: Mmap,
        debug: Option<&Path>,
        slice: SliceChoice,
    ) -> Result<Self, Error> {
        if let Some(given) = debug {
            let what = "a static library's objects have their own debug information";
            let what = std::io::Error::new(std::io::ErrorKind::InvalidInput, what);
            return Err(Error::io(given)(what));
        }
        let image = AnyImage::parse_with(&data, slice).map_err(Error::format(path))?;
        let library = image.static_library();
        let member_pdbs = library.map_or_else(Vec::new, |l| static_library::pdbs(path, l));
        if library.is_none_or(|l| static_library::debug_info(path, l, &member_pdbs).is_none()) {
            return Err(Error::NoDebug {
                path: path.to_path_buf(),
                what: "debug information",
                tried: Vec::new(),
            });
        }
        drop(image);
        let again = turbonop_member::open(path).unwrap_or_else(|_| Mmap::from(data.to_vec()));
        Ok(Self {
            path: path.to_path_buf(),
            data,
            debug_path: path.to_path_buf(),
            debug: DebugFile::Mapped(again),
            splits: Vec::new(),
            objects: Vec::new(),
            member_pdbs,
            slice,
            missing: None,
            placed: OnceLock::new(),
            archives: Vec::new(),
        })
    }

    /// The debug information read from the objects of the image's debug
    /// map (see [`Opened::open`]).
    fn debug_map_info(&self, image: &AnyImage<'_>) -> Result<DebugInfo<'_>, Error> {
        use turbonop_debuginfo::dwarf_backend::DwarfInfo;
        // (The debug map's image: always mapped, as the image itself.)
        let debug = self.debug.bytes().unwrap_or_default();
        let image_data = match turbonop_macho::fat_slice(debug, self.slice) {
            Some((_, slice)) => slice,
            None => debug,
        };
        let mut d = DwarfInfo::from_debug_map(image_data).map_err(Error::format(&self.path))?;
        let map = image
            .macho_image()
            .map(turbonop_macho_image::ImageFile::debug_map)
            .unwrap_or_default();
        for o in &self.objects {
            let Some(entry) = map.get(o.entry) else {
                continue;
            };
            let library = o.member.as_ref().map_or("", |m| m.2.as_str());
            let path = o.path.display().to_string();
            let object = o.member.as_ref().map_or(path.as_str(), |m| m.3.as_str());
            // (An object without DWARF, or not one: left out.)
            let _ = d.add_object(o.data(), &entry.symbols, library, object);
        }
        Ok(DebugInfo::Dwarf(Box::new(d)))
    }

    /// The program: the image and its debug information parsed, checked to
    /// go together.
    ///
    /// # Errors
    ///
    /// If the debug information can't be read, or doesn't go with the
    /// image (or the image can't be analyzed).
    pub fn program(&self) -> Result<Program<'_>, Error> {
        let mut image =
            AnyImage::parse_with(&self.data, self.slice).map_err(Error::format(&self.path))?;
        let debug = self.debug_info_of(&image, Half::Whole)?;
        let data = image.data();
        if let Some(file) = self.placed.get_or_init(|| image.placed_file()) {
            image = image.placed_in(file).map_err(Error::format(&self.path))?;
        }
        self.program_of(image, data, debug)
    }

    /// The program as its .NET metadata has it, with its PDB's lines and
    /// locals: of a mixed image (C++/CLI's), its managed half.
    ///
    /// # Errors
    ///
    /// As [`Opened::program`].
    pub fn managed_program(&self) -> Result<Program<'_>, Error> {
        let image =
            AnyImage::parse_with(&self.data, self.slice).map_err(Error::format(&self.path))?;
        let debug = self.debug_info_of(&image, Half::Managed)?;
        let data = image.data();
        self.program_of(image, data, debug)
    }

    fn program_of<'a>(
        &'a self,
        image: AnyImage<'a>,
        data: &'a [u8],
        debug: DebugInfo<'a>,
    ) -> Result<Program<'a>, Error> {
        model::check(&image, &debug).map_err(|why| Error::Unsupported {
            path: self.path.clone(),
            why,
        })?;
        Ok(Program {
            path: &self.path,
            debug_path: &self.debug_path,
            split_paths: self.split_paths().collect(),
            image,
            data,
            debug,
            slice: self.slice,
            archives: (self.archives.iter())
                .map(|(path, data)| (path.as_path(), &**data))
                .collect(),
            model: OnceLock::new(),
            symbols: OnceLock::new(),
            references: OnceLock::new(),
        })
    }

    /// The debug information, parsed (with its split DWARF files, or the
    /// objects of its debug map), not checked against the image.
    ///
    /// # Errors
    ///
    /// If the image or the debug information can't be read.
    pub fn debug_info(&self) -> Result<DebugInfo<'_>, Error> {
        let image =
            AnyImage::parse_with(&self.data, self.slice).map_err(Error::format(&self.path))?;
        self.debug_info_of(&image, Half::Whole)
    }

    fn debug_info_of<'a>(
        &'a self,
        image: &AnyImage<'a>,
        half: Half,
    ) -> Result<DebugInfo<'a>, Error> {
        if let Some(library) = image.static_library() {
            return Ok(static_library::debug_info(
                &self.path,
                library,
                &self.member_pdbs,
            ));
        }
        if self.missing.is_some() {
            return Ok(native_aot::joined(image, DebugInfo::none(image)));
        }
        let mut debug = if self.objects.is_empty() {
            self.debug
                .parse(self.slice)
                .map_err(Error::format(&self.debug_path))?
        } else {
            self.debug_map_info(image)?
        };
        add_splits(&mut debug, &self.splits);
        let Some(pe) = managed_pe(image) else {
            return Ok(native_aot::joined(image, debug));
        };
        let ids = image.debug_ids();
        let is_its = ids.is_empty() || ids.iter().any(|id| debug.matches(id));
        Ok(match debug {
            DebugInfo::Clr(c) if c.image().is_none() => {
                let joined = c.join(pe).map_err(Error::format(&self.path))?;
                DebugInfo::Clr(Box::new(joined))
            }
            // (A Windows PDB: the lines and locals of the metadata's methods.)
            // But of a mixed image it says more than the metadata: what the
            // native code is too.
            DebugInfo::Pdb(pdb) if is_its => {
                let metadata = ClrInfo::of_image(pe).map_err(Error::format(&self.path))?;
                let is_mixed = metadata.image().is_some_and(CliImage::is_mixed);
                if is_mixed && half == Half::Whole {
                    return Ok(DebugInfo::Pdb(pdb));
                }
                DebugInfo::Clr(Box::new(metadata.with_windows_pdb(pdb)))
            }
            debug => debug,
        })
    }

    /// The image of a universal file it reads: the one chosen.
    pub fn slice(&self) -> SliceChoice {
        self.slice
    }

    /// Whether the debug information is read from the objects of a Mach-O
    /// image's debug map (it has no dSYM).
    pub fn is_debug_map(&self) -> bool {
        !self.objects.is_empty()
    }

    /// The bytes of each object file of the debug map (see
    /// [`Opened::is_debug_map`]).
    pub fn debug_map_objects(&self) -> impl Iterator<Item = &[u8]> {
        self.objects.iter().map(MapObject::data)
    }

    /// Each object file of the debug map: its name (`lib.a(member.o)` for
    /// an archive's member) and its bytes.
    pub fn debug_map_files(&self) -> impl Iterator<Item = (String, &[u8])> {
        self.objects.iter().map(|o| {
            let name = match &o.member {
                Some((_, _, archive, member)) => format!("{archive}({member})"),
                None => o.path.display().to_string(),
            };
            (name, o.data())
        })
    }

    /// The image's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The debug information's path (the image's, if it holds its own).
    pub fn debug_path(&self) -> &Path {
        &self.debug_path
    }

    /// The split DWARF files found (a `.dwp`, or `.dwo` files), or the
    /// object files (and archives) of a Mach-O image's debug map.
    pub fn split_paths(&self) -> impl Iterator<Item = &Path> {
        let mut objects: Vec<&Path> = Vec::new();
        for o in &self.objects {
            if !objects.contains(&o.path.as_path()) {
                objects.push(&o.path);
            }
        }
        self.splits.iter().map(|(p, _)| p.as_path()).chain(objects)
    }

    /// The image's bytes.
    pub fn data(&self) -> &[u8] {
        &self.data
    }
}

/// A program's symbols, and which of 32-bit ARM's code is T32: for a
/// stripped program, finding its functions says it.
#[derive(Default)]
struct Named {
    symbols: Arc<Vec<Symbol>>,
    thumb: Option<turbonop_image::ThumbCode>,
}

/// A loaded program: its image and debug information, and what is built
/// from them on first use.
pub struct Program<'a> {
    /// The image's path.
    pub path: &'a Path,
    /// The debug information's path.
    pub debug_path: &'a Path,
    /// The split DWARF files read with it.
    pub split_paths: Vec<&'a Path>,
    /// The image, parsed: of an object, one whose code and data hold the
    /// addresses they would once linked ([`AnyImage::placed_in`]), not the
    /// file's bytes ([`Opened::data`]).
    pub image: AnyImage<'a>,
    /// The image's bytes, as the file has them.
    pub data: &'a [u8],
    /// Its debug information, parsed.
    pub debug: DebugInfo<'a>,
    /// A universal file's image: the one chosen.
    pub slice: SliceChoice,
    /// The archives given that it may have been linked with.
    archives: Vec<(&'a Path, &'a [u8])>,
    model: OnceLock<Arc<Model>>,
    symbols: OnceLock<Arc<Named>>,
    references: OnceLock<Arc<Xref>>,
}

/// Whether a program dropped leaves what it built for the process's exit
/// to reclaim (see [`leave_to_exit`]).
static LEAVE_TO_EXIT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// In a process that runs one command and exits: a program dropped leaves
/// its symbols and model (millions of allocations, which take a good part
/// of a second to free) for the exit to reclaim.
pub fn leave_to_exit(on: bool) {
    LEAVE_TO_EXIT.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Done with `value`: left for the exit to reclaim, in a process that runs
/// one command (see [`leave_to_exit`]); otherwise dropped.
pub fn dispose<T>(value: T) {
    if LEAVE_TO_EXIT.load(std::sync::atomic::Ordering::Relaxed) {
        std::mem::forget(value);
    } else {
        drop(value);
    }
}

impl Drop for Program<'_> {
    fn drop(&mut self) {
        if LEAVE_TO_EXIT.load(std::sync::atomic::Ordering::Relaxed) {
            std::mem::forget(self.references.take());
            std::mem::forget(self.symbols.take());
            std::mem::forget(self.model.take());
        }
    }
}

impl Program<'_> {
    /// Its debug files' paths.
    fn debug_files(&self) -> Vec<&Path> {
        let mut debug = vec![self.debug_path];
        debug.extend(&self.split_paths);
        debug
    }

    /// The paths of the files it is read from: its image, then its debug
    /// files, and the archives given (as [`cache::remember`] takes them).
    pub fn files(&self) -> Vec<&Path> {
        let mut all = vec![self.path];
        all.extend(self.debug_files());
        all.extend(self.archives.iter().map(|a| a.0));
        all
    }

    /// Its model: sections, groups, compilands, libraries, contributions.
    ///
    /// # Errors
    ///
    /// If the debug information is damaged.
    pub fn model(&self) -> Result<&Model, Error> {
        if let Some(m) = self.model.get() {
            return Ok(m);
        }
        let build = || {
            let mut model = model::model(&self.image, &self.debug)?;
            turbonop_size::libraries::name_from_units(&mut model, &self.image, &self.debug);
            if !self.archives.is_empty() {
                archives::name(&mut model, &self.image, &self.archives, self.slice);
            }
            Ok(model)
        };
        let build = || build().map_err(Error::format(self.debug_path));
        let m = cache::remember(&self.files(), self.slice, "model", build)?;
        Ok(self.model.get_or_init(|| m))
    }

    /// Its symbols: kept (see [`cache`]), or built.
    ///
    /// # Errors
    ///
    /// If the debug information is damaged.
    pub fn symbols(&self) -> Result<&[Symbol], Error> {
        if let Some(s) = self.symbols.get() {
            return Ok(&s.symbols);
        }
        let model = self.model()?;
        let arm = self.image.arch() == turbonop_core::Arch::Arm;
        let build = || -> Result<Named, Error> {
            let built = std::cell::Cell::new(false);
            let build = || {
                built.set(true);
                symbols::build(&self.image, &self.debug, model)
                    .map_err(Error::format(self.debug_path))
            };
            let mut symbols = cache::indexed(self.path, &self.debug_files(), self.slice, build)?;
            // (An index file doesn't say which are T32: finding them does.)
            if arm && !built.get() && symbols.iter().any(|s| s.kind == SymbolKind::Inferred) {
                symbols = build()?;
            }
            let thumb = arm.then(|| turbonop_image::ThumbCode::of(&self.image));
            Ok(Named {
                symbols: Arc::new(symbols),
                thumb,
            })
        };
        // (The model is built first: building symbols must not wait for it
        // while holding their place.)
        let s = cache::remember(&self.files(), self.slice, "symbols", build)?;
        if let Some(thumb) = &s.thumb {
            self.image.settle_thumb(thumb.clone());
        }
        Ok(&self.symbols.get_or_init(|| s).symbols)
    }

    /// What refers to what in it, and what keeps each part of it (its
    /// cross-reference graph): kept (see [`cache`]), or built.
    ///
    /// # Errors
    ///
    /// If the debug information is damaged, or the image's format has no
    /// such graph.
    pub fn references(&self) -> Result<&Arc<Xref>, Error> {
        if let Some(x) = self.references.get() {
            return Ok(x);
        }
        // (What it is built from first, as for the symbols.)
        let model = self.model()?;
        let symbols = self.symbols()?;
        let build = || {
            let unnamed = xref::Unnamed::WithPointers;
            xref::build(&self.image, &self.debug, model, symbols, unnamed)
                .map_err(|why| self.no_references(why))
        };
        let x = cache::remember(&self.files(), self.slice, "references", build)?;
        Ok(self.references.get_or_init(|| x))
    }

    /// Why its references can't be read.
    fn no_references(&self, why: xref::Error) -> Error {
        match why {
            xref::Error::Debug(error) => Error::format(self.debug_path)(error),
            why => Error::References {
                path: self.path.to_path_buf(),
                why,
            },
        }
    }

    /// Where its code is from in the source: kept (see [`cache`]), or read.
    ///
    /// # Errors
    ///
    /// If the debug information is damaged.
    pub fn source_lines(&self) -> Result<Arc<SourceLines>, Error> {
        source_lines(&self.debug, &self.files(), self.slice).map_err(Error::format(self.debug_path))
    }

    /// Where its code was written, inlined code too (see
    /// [`DebugInfo::innermost_source_lines`]): kept (see [`cache`]), or read.
    ///
    /// # Errors
    ///
    /// If the debug information is damaged.
    pub fn innermost_source_lines(&self) -> Result<Arc<SourceLines>, Error> {
        cache::remember(&self.files(), self.slice, "innermost source lines", || {
            self.debug.innermost_source_lines()
        })
        .map_err(Error::format(self.debug_path))
    }

    /// The classes its debug information defines: kept (see [`cache`]), or
    /// read.
    ///
    /// # Errors
    ///
    /// If the debug information is damaged.
    pub fn classes(&self) -> Result<Arc<classes::Classes>, Error> {
        classes::classes(&self.debug, &self.files(), self.slice)
            .map_err(Error::format(self.debug_path))
    }

    /// Every copy of a function inlined into another: kept (see [`cache`]),
    /// or read.
    ///
    /// # Errors
    ///
    /// If the debug information is damaged.
    pub fn inline_sites(&self) -> Result<Arc<InlineSites>, Error> {
        cache::remember(&self.files(), self.slice, "inline sites", || {
            let mut sites = self.debug.inline_sites()?;
            inlined_names::with_files(&mut sites, &self.debug, || self.source_lines().ok());
            Ok(sites)
        })
        .map_err(Error::format(self.debug_path))
    }

    /// Which of its functions and data are alike, by `mode`: kept (see
    /// [`cache`]), or built.
    ///
    /// # Errors
    ///
    /// As [`Program::references`].
    pub fn fingerprints(&self, mode: fingerprint::Mode) -> Result<Arc<Fingerprints>, Error> {
        let model = self.model()?;
        let x = self.references()?;
        let what = format!("fingerprints {mode:?}");
        cache::remember(&self.files(), self.slice, &what, || {
            Ok(fingerprint::build(&self.image, model, x, mode))
        })
    }

    /// Its model and symbols, built if they aren't, shared (for callers
    /// that keep them past the program).
    ///
    /// # Errors
    ///
    /// If the debug information is damaged.
    pub fn into_built(mut self) -> Result<(Arc<Model>, Arc<Vec<Symbol>>), Error> {
        self.symbols()?;
        // (Both are built now.)
        let model = self.model.take().unwrap_or_default();
        let symbols = self.symbols.take().unwrap_or_default();
        Ok((model, Arc::clone(&symbols.symbols)))
    }
}
