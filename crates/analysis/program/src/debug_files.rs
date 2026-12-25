//! Where an image's debug information is, when it isn't in the image: the
//! files, found and opened.

use super::*;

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

/// `image`, if it is managed: a PE image with .NET metadata that reads.
pub(super) fn managed_pe<'i, 'a>(
    image: &'i AnyImage<'a>,
) -> Option<&'i turbonop_pe_image::ImageFile<'a>> {
    image.pe().filter(|pe| ClrInfo::of_image(pe).is_ok())
}

/// The type server of the object `data` at `object_path` (the PDB a `/Zi`
/// object's types are in), opened: where the object says it is, else by
/// its name beside the object; the one whose GUID is the one the object
/// records (or any, if that is unset, as `/Brepro` leaves it).
pub(super) fn type_server(object_path: &Path, data: &[u8]) -> Option<Mmap> {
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
pub(super) struct MapObject {
    /// The file (the archive, for a member of one).
    pub(super) path: PathBuf,
    pub(super) map: Mmap,
    /// The member's place in the archive (start, end), the archive's
    /// path (as the debug map names it), and the member's name, for a
    /// member of one.
    pub(super) member: Option<(usize, usize, String, String)>,
    /// Its entry of the debug map.
    pub(super) entry: usize,
}

impl MapObject {
    pub(super) fn data(&self) -> &[u8] {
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
pub(super) fn path_of_bytes(bytes: &[u8]) -> PathBuf {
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
pub(super) fn open_debug_map(image_path: &Path, image: &AnyImage<'_>) -> Vec<MapObject> {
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
pub(super) fn member_place(data: &[u8], name: &str) -> Option<(usize, usize)> {
    let archive = turbonop_archive::Archive::parse(data).ok()?;
    let m = archive.files().find(|m| &*m.name == name.as_bytes())?;
    let start = usize::try_from(m.data_offset).ok()?;
    Some((start, start.checked_add(m.data.len())?))
}
