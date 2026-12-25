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
pub mod cache;
pub mod classes;
pub mod data;
mod error;
pub mod locate;
pub mod maps;
mod static_library;
pub mod variables;
pub mod vtables;

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

pub use error::Error;
use turbonop_clr::CliImage;
use turbonop_debuginfo::bytecode_backend::Shares;
use turbonop_debuginfo::clr_backend::{self, ClrInfo};
use turbonop_debuginfo::{DebugInfo, InlineSites, SourceLines};
use turbonop_image::{AnyImage, ImageView};
use turbonop_macho::SliceChoice;
use turbonop_mmap::Mmap;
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

/// The debug information for the image at `image_path`: `given`, if one
/// is; else the image itself, if it has DWARF of its own; else the first
/// file of those the image's debug identities name, beside it or in the
/// symbol directories (see `turbonop_debuginfo::candidate_paths_in` and
/// `symbol_dirs`), that matches it; and its path.
pub fn find_debug(
    image_path: &Path,
    image: &AnyImage<'_>,
    given: Option<&Path>,
    slice: SliceChoice,
) -> Result<(PathBuf, Mmap), Error> {
    let (path, file) = find_debug_file(image_path, image, given, slice)?;
    let map = file.into_mmap().map_err(Error::io(&path))?;
    Ok((path, map))
}

/// A debug information file: its bytes, mapped (or, where nothing can be
/// mapped, read whole); or, where nothing can be mapped, a PDB read by
/// range, its streams read as they are asked for (WebAssembly's memory,
/// 4 GiB, need not hold a big program's PDB whole beside what is built
/// from it).
pub enum DebugFile {
    /// Its bytes.
    Mapped(Mmap),
    /// A PDB, read by range.
    Read(turbonop_mmap::ReadFile),
}

impl DebugFile {
    /// Opens the file at `path` (`named`: a path a file named, checked as
    /// [`Mmap::open_named`] checks it).
    pub fn open(path: &Path, named: bool) -> std::io::Result<Self> {
        #[cfg(not(any(windows, unix)))]
        {
            let file = if named {
                turbonop_mmap::ReadFile::open_named(path)?
            } else {
                turbonop_mmap::ReadFile::open(path)?
            };
            use turbonop_mmap::Source;
            let mut head = [0u8; 32];
            let n = usize::try_from(file.len()).map_or(head.len(), |l| l.min(head.len()));
            if file.fill(0, &mut head[..n]) && turbonop_pdb::check(&head[..n]).is_ok() {
                return Ok(Self::Read(file));
            }
            file.read_all().map(Self::Mapped)
        }
        #[cfg(any(windows, unix))]
        {
            if named {
                Mmap::open_named(path)
            } else {
                turbonop_member::open(path)
            }
            .map(Self::Mapped)
        }
    }

    /// Its debug information, parsed (of a universal dSYM, the image
    /// `slice` chooses).
    pub fn parse(&self, slice: SliceChoice) -> turbonop_core::Result<DebugInfo<'_>> {
        match self {
            Self::Mapped(m) => DebugInfo::parse_with(m, slice),
            Self::Read(r) => DebugInfo::parse_source(r),
        }
    }

    /// Its bytes, if it is held whole.
    pub fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Mapped(m) => Some(m),
            Self::Read(_) => None,
        }
    }

    /// Its bytes, read whole if they aren't.
    pub fn into_mmap(self) -> std::io::Result<Mmap> {
        match self {
            Self::Mapped(m) => Ok(m),
            Self::Read(r) => r.read_all(),
        }
    }
}

/// [`find_debug`]'s file, as a [`DebugFile`]: a PDB read by range where
/// nothing can be mapped.
///
/// # Errors
///
/// As [`find_debug`].
pub fn find_debug_file(
    image_path: &Path,
    image: &AnyImage<'_>,
    given: Option<&Path>,
    slice: SliceChoice,
) -> Result<(PathBuf, DebugFile), Error> {
    if let Some(p) = given {
        let map = DebugFile::open(p, false).map_err(Error::io(p))?;
        return Ok((p.to_path_buf(), map));
    }
    // (An image with its own DWARF: ELF's, Mach-O's, WebAssembly's, and
    // a PE image MinGW built. A PE image's own isn't a PDB.)
    // A managed (.NET) image's metadata is its debug information; its
    // PDB has the lines: in it (a portable one), or a file found as any PDB is.
    let managed = managed_pe(image);
    if let Some(pdb) = managed.and_then(clr_backend::embedded_pdb) {
        return Ok((image_path.to_path_buf(), DebugFile::Mapped(Mmap::from(pdb))));
    }
    if managed.is_none() && DebugInfo::parse(image.data()).is_ok() {
        // (An image fetched into memory has no file to map again.)
        let map =
            turbonop_member::open(image_path).unwrap_or_else(|_| Mmap::from(image.data().to_vec()));
        return Ok((image_path.to_path_buf(), DebugFile::Mapped(map)));
    }
    // (A COFF object's CodeView: read as the PDB a linker would write of
    // it, with its type server's types, if it names one that is found.)
    let server = type_server(image_path, image.data());
    if let Some(pdb) = turbonop_debuginfo::coff_object::pdb_of_with(image.data(), server.as_deref())
    {
        return Ok((image_path.to_path_buf(), DebugFile::Mapped(Mmap::from(pdb))));
    }
    let ids = image.debug_ids();
    let servers = server::servers();
    let mut dirs = turbonop_debuginfo::symbol_dirs();
    // (What was fetched before is in the symbol cache.)
    if let Some(c) = &servers.cache
        && !dirs.contains(c)
    {
        dirs.push(c.clone());
    }
    let mut tried = Vec::new();
    for id in &ids {
        for candidate in turbonop_debuginfo::candidate_paths_in(image_path, id, &dirs) {
            let Ok(map) = DebugFile::open(&candidate, true) else {
                tried.push(format!("{} (not found)", candidate.display()));
                continue;
            };
            let matched = match map.parse(slice) {
                Ok(d) if d.matches(id) => Ok(true),
                Ok(_) => Ok(false),
                Err(e) => Err(e),
            };
            match matched {
                Ok(true) => return Ok((candidate, map)),
                Ok(false) => tried.push(format!("{} (does not match)", candidate.display())),
                Err(e) => tried.push(format!("{} ({e})", candidate.display())),
            }
        }
    }
    // Then the symbol servers, if any are given.
    for id in &ids {
        for at in server::locations(&servers, id) {
            let is_it = |data: &[u8]| match DebugInfo::parse_with(data, slice) {
                Ok(d) if d.matches(id) => Ok(()),
                Ok(_) => Err("does not match".to_string()),
                Err(e) => Err(e.to_string()),
            };
            match server::fetch(&at, is_it) {
                Ok((map, ())) => {
                    let found = at.cached.unwrap_or_else(|| PathBuf::from(at.url));
                    return Ok((found, DebugFile::Mapped(map)));
                }
                Err(missed) => tried.push(format!("{} ({missed})", at.url)),
            }
        }
    }
    if managed.is_some() {
        let map =
            turbonop_member::open(image_path).unwrap_or_else(|_| Mmap::from(image.data().to_vec()));
        return Ok((image_path.to_path_buf(), DebugFile::Mapped(map)));
    }
    // (PE images name PDBs; the others' debug information is DWARF.)
    let what = if image.coff().is_some() {
        "PDB"
    } else {
        "debug information"
    };
    // (An image that names nothing has nothing tried.)
    if ids.is_empty() {
        tried.clear();
    }
    // Places with nothing there, past the first few, are counted.
    const SHOWN: usize = 6;
    let missing = tried.iter().filter(|t| t.ends_with("(not found)")).count();
    if missing > SHOWN {
        let mut kept = 0;
        tried.retain(|t| {
            if !t.ends_with("(not found)") {
                return true;
            }
            kept += 1;
            kept <= SHOWN
        });
        tried.push(format!("{} more places (not found)", missing - SHOWN));
    }
    Err(Error::NoDebug {
        path: image_path.to_path_buf(),
        what,
        tried,
    })
}

/// What of a mixed image (C++/CLI's) is asked for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Half {
    /// All of it, as its PDB has it.
    Whole,
    /// Its IL, as its metadata has it.
    Managed,
}

/// `image`, if it is managed: a PE image with .NET metadata that reads.
fn managed_pe<'i, 'a>(image: &'i AnyImage<'a>) -> Option<&'i turbonop_pe_image::ImageFile<'a>> {
    image.pe().filter(|pe| ClrInfo::of_image(pe).is_ok())
}

/// The type server of the object `data` at `object_path` (the PDB a `/Zi`
/// object's types are in), opened: where the object says it is, else by
/// its name beside the object; the one whose GUID is the one the object
/// records (or any, if that is unset, as `/Brepro` leaves it).
fn type_server(object_path: &Path, data: &[u8]) -> Option<Mmap> {
    let (guid, _, name) = turbonop_debuginfo::coff_object::type_server(data)?;
    let recorded = path_of_bytes(name);
    let mut candidates = vec![recorded];
    if let Some(file) = name
        .rsplit(|&b| b == b'\\' || b == b'/')
        .next()
        .filter(|n| !n.is_empty())
    {
        candidates.push(
            object_path
                .parent()
                .unwrap_or(Path::new(""))
                .join(path_of_bytes(file)),
        );
    }
    candidates.into_iter().find_map(|p| {
        let map = Mmap::open_named(&p).ok()?;
        let pdb = turbonop_pdb::Pdb::parse(&map).ok()?;
        (guid == [0xFF; 16] || pdb.info().guid() == guid).then_some(())?;
        drop(pdb);
        Some(map)
    })
}

/// The split DWARF files the debug information at `debug_path` (of the
/// image at `image_path`) names, opened: its `.dwp` package if there is
/// one, else each `.dwo` file found (see
/// [`turbonop_debuginfo::dwarf_backend::split_paths`]). Those not found are left
/// out: their compilands are then their skeletons alone.
pub fn open_splits(
    image_path: &Path,
    debug_path: &Path,
    debug: &DebugInfo<'_>,
) -> Vec<(PathBuf, Mmap)> {
    use turbonop_debuginfo::dwarf_backend as dwarf;
    let Some(d) = debug.dwarf() else {
        return Vec::new();
    };
    let files = d.split_files();
    if files.is_empty() {
        return Vec::new();
    }
    for p in dwarf::package_paths(image_path, debug_path) {
        if let Ok(map) = Mmap::open_named(&p) {
            return vec![(p, map)];
        }
    }
    let mut out: Vec<(PathBuf, Mmap)> = Vec::new();
    for f in &files {
        for p in dwarf::split_paths(image_path, debug_path, f) {
            if out.iter().any(|(q, _)| *q == p) {
                break;
            }
            if let Ok(map) = Mmap::open_named(&p) {
                out.push((p, map));
                break;
            }
        }
    }
    out
}

/// Adds split DWARF files (from [`open_splits`]) to `debug`. Files that
/// aren't split DWARF are left out.
pub fn add_splits<'d>(debug: &mut DebugInfo<'d>, splits: &'d [(PathBuf, Mmap)]) {
    if let Some(d) = debug.dwarf_mut() {
        for (_, map) in splits {
            let _ = d.add_split(map);
        }
    }
}

/// An object file of a Mach-O image's debug map, opened.
struct MapObject {
    /// The file (the archive, for a member of one).
    path: PathBuf,
    map: Mmap,
    /// The member's place in the archive (start, end), the archive's
    /// path (as the debug map names it), and the member's name, for a
    /// member of one.
    member: Option<(usize, usize, String, String)>,
    /// Its entry of the debug map.
    entry: usize,
}

impl MapObject {
    fn data(&self) -> &[u8] {
        match &self.member {
            Some((start, end, ..)) => self.map.get(*start..*end).unwrap_or_default(),
            None => &self.map,
        }
    }
}

/// Where the debug map's object path `oso` may be, in order: a relative
/// path from the image's directory (the linker's, often), then as written
/// (from the current directory), then by its name beside the image. A
/// member of an archive (`lib.a(member.o)`) is the archive's path and the
/// member's name.
pub fn debug_map_paths(image_path: &Path, oso: &[u8]) -> (Vec<PathBuf>, Option<String>) {
    // (As bytes: a path needn't be UTF-8, and on Unix is opened as it is.)
    let (file, member) = match oso.strip_suffix(b")").and_then(|t| {
        let i = t.iter().position(|&b| b == b'(')?;
        Some((&t[..i], &t[i + 1..]))
    }) {
        Some((archive, member)) if !archive.is_empty() => {
            (archive, Some(String::from_utf8_lossy(member).into_owned()))
        }
        _ => (oso, None),
    };
    let dir = image_path.parent().unwrap_or(Path::new(""));
    let written = path_of_bytes(file);
    let mut out = Vec::new();
    if written.is_relative() {
        out.push(dir.join(&written));
    }
    out.push(written);
    if let Some(name) = file
        .rsplit(|&b| b == b'\\' || b == b'/')
        .next()
        .filter(|n| !n.is_empty())
    {
        out.push(dir.join(path_of_bytes(name)));
    }
    out.dedup();
    (out, member)
}

/// A path a file records, from its bytes: on Unix as they are; elsewhere
/// (Windows' paths are UTF-16) read as UTF-8.
fn path_of_bytes(bytes: &[u8]) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
    }
}

/// Opens the object files `image`'s debug map names (those found).
fn open_debug_map(image_path: &Path, image: &AnyImage<'_>) -> Vec<MapObject> {
    // (An object has no debug map: a linker leaves it.)
    let Some(macho) = image.macho_image() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (entry, o) in macho.debug_map().iter().enumerate() {
        if o.symbols.is_empty() {
            continue;
        }
        let (paths, member) = debug_map_paths(image_path, o.path);
        for p in paths {
            let Ok(map) = Mmap::open_named(&p) else {
                continue;
            };
            let place = match &member {
                None => None,
                Some(name) => {
                    let Some(place) = member_place(&map, name) else {
                        continue;
                    };
                    // (The archive as the debug map names it, wherever
                    // it was found.)
                    let archive = o.path.iter().rposition(|&b| b == b'(').map_or_else(
                        || p.display().to_string(),
                        |i| String::from_utf8_lossy(&o.path[..i]).into_owned(),
                    );
                    Some((place.0, place.1, archive, name.clone()))
                }
            };
            out.push(MapObject {
                path: p,
                map,
                member: place,
                entry,
            });
            break;
        }
    }
    out
}

/// Where the archive `data`'s member `name` is in it (start, end).
fn member_place(data: &[u8], name: &str) -> Option<(usize, usize)> {
    let archive = turbonop_archive::Archive::parse(data).ok()?;
    let m = archive.files().find(|m| &*m.name == name.as_bytes())?;
    let start = usize::try_from(m.data_offset).ok()?;
    Some((start, start.checked_add(m.data.len())?))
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
                })
            }
            opened => opened,
        }
    }

    /// Why there is no debug information ([`Error::NoDebug`]), if there is
    /// none: what is known of the program is what its image shows.
    pub fn missing_debug(&self) -> Option<&Error> {
        self.missing.as_ref()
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
                if objects.is_empty() {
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
                    missing: None,
                    placed: OnceLock::new(),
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
            return Ok(DebugInfo::none(image));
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
            return Ok(debug);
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
    /// files (as [`cache::remember`] takes them).
    pub fn files(&self) -> Vec<&Path> {
        let mut all = vec![self.path];
        all.extend(self.debug_files());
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
            turbonop_size::libraries::name_from_units(&mut model, &self.debug);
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
            self.debug.inline_sites()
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
