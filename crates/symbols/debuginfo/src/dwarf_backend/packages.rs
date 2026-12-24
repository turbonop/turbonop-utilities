//! Split DWARF: the files that hold the rest of the skeleton units, and
//! `.dwp` packages of them.

use super::*;

/// Where to look for the `.dwp` package of the debug information at
/// `debug_path` (of the image at `image_path`), in order, as GDB and LLDB
/// look: the debug file's name with `.dwp` added (or in place of a
/// `.debug`), then the image's.
pub fn package_paths(image_path: &Path, debug_path: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let with = |p: &Path, ext: &str| {
        let mut s = p.as_os_str().to_owned();
        s.push(ext);
        PathBuf::from(s)
    };
    let mut push = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    push(with(debug_path, ".dwp"));
    if debug_path.extension().is_some_and(|e| e == "debug") {
        push(debug_path.with_extension("dwp"));
    }
    push(with(image_path, ".dwp"));
    out
}

/// Where to look for the split file `f`, which the debug information at
/// `debug_path` (of the image at `image_path`) names, in order: its path
/// (absolute, or relative to an absolute compilation directory), then by
/// the debug file's directory and the image's, relative to a relative
/// compilation directory and not.
///
/// Only a name ending in `.dwo` is followed, and never to a UNC or device
/// path (`\\server\share`, `//server`): the names are the file's to
/// choose, and the file may be hostile.
pub fn split_paths(image_path: &Path, debug_path: &Path, f: &SplitFile) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let remote = |s: &str| {
        let s = s.as_bytes();
        s.len() >= 2 && matches!(s[0], b'/' | b'\\') && matches!(s[1], b'/' | b'\\')
    };
    let dwo = f
        .name
        .len()
        .checked_sub(4)
        .and_then(|i| f.name.get(i..))
        .is_some_and(|e| e.eq_ignore_ascii_case(".dwo"));
    if !dwo || f.name.contains('\0') || f.comp_dir.contains('\0') || remote(&f.name) {
        return out;
    }
    let comp_dir = if remote(&f.comp_dir) {
        ""
    } else {
        f.comp_dir.as_str()
    };
    let mut push = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    let name = Path::new(&f.name);
    let absolute = |p: &Path| p.has_root() || p.is_absolute();
    if absolute(name) {
        push(name.to_path_buf());
    } else if absolute(Path::new(comp_dir)) {
        push(Path::new(comp_dir).join(name));
    }
    // (The recorded name may use either separator, whatever the host's.)
    let base = f.name.rsplit(['/', '\\']).next().unwrap_or_default();
    for dir in [debug_path.parent(), image_path.parent()] {
        let dir = dir.unwrap_or(Path::new(""));
        if !absolute(name) {
            if !comp_dir.is_empty() && !absolute(Path::new(comp_dir)) {
                push(dir.join(comp_dir).join(name));
            }
            push(dir.join(name));
        }
        if !base.is_empty() {
            push(dir.join(base));
        }
    }
    out
}

/// The units a `.dwp`'s `.debug_cu_index` or `.debug_tu_index` lists
/// (versions 2, GNU's, and 5), or `None` if it is damaged.
pub(super) fn package_rows(d: &[u8], endian: Endian) -> Option<Vec<Row>> {
    use turbonop_dwarf::Reader;
    let version = if Reader::new(d, 0, endian).uint(2)? == 5 {
        5
    } else if Reader::new(d, 0, endian).uint(4)? == 2 {
        2
    } else {
        return None;
    };
    let mut r = Reader::new(d, 4, endian);
    let columns = usize::try_from(r.uint(4)?).ok()?;
    let units = usize::try_from(r.uint(4)?).ok()?;
    let slots = usize::try_from(r.uint(4)?).ok()?;
    // The signatures and their row numbers, which aren't needed: rows are
    // read in order.
    r.bytes(u64::try_from(slots.checked_mul(12)?).ok()?)?;
    if columns > 16 {
        return None;
    }
    // Every unit has a column (its info, at least): units with none are
    // a damaged index's (whose tables, empty, wouldn't bound them).
    if columns == 0 {
        return (units == 0).then(Vec::new);
    }
    let ids = (0..columns)
        .map(|_| r.uint(4))
        .collect::<Option<Vec<u64>>>()?;
    let table = units.checked_mul(columns)?.checked_mul(4)?;
    let offsets = r.bytes(u64::try_from(table).ok()?)?;
    let sizes = r.bytes(u64::try_from(table).ok()?)?;
    let mut rows = Vec::with_capacity(units.min(d.len()));
    for unit in 0..units {
        let mut row = Row::default();
        let mut has_unit = false;
        for (c, &id) in ids.iter().enumerate() {
            let at = (unit * columns + c) * 4;
            let off = Reader::new(offsets, at, endian).uint(4)?;
            let size = Reader::new(sizes, at, endian).uint(4)?;
            match (version, id) {
                (_, 1) | (2, 2) => {
                    row.types = id == 2;
                    row.start = off;
                    row.end = off + size;
                    has_unit = true;
                }
                (_, 3) => row.abbrev = off,
                (_, 5) => row.loc = off,
                (_, 6) => row.str_offsets = off,
                (5, 8) => row.rnglists = off,
                _ => {}
            }
        }
        if has_unit {
            rows.push(row);
        }
    }
    Some(rows)
}

impl<'data> DwarfInfo<'data> {
    /// The split files this file's skeleton units name, in order.
    pub fn split_files(&self) -> Vec<SplitFile> {
        let read = |m: &UnitMeta| {
            if m.file != 0 || m.section != UnitSection::Info {
                return None;
            }
            let (u, a) = self.unit(m)?;
            let d = u.entry(a, u.dies)?;
            let name = Self::string(&u, &d, DW_AT_DWO_NAME)
                .or_else(|| Self::string(&u, &d, DW_AT_GNU_DWO_NAME))?;
            Some(SplitFile {
                name,
                comp_dir: Self::string(&u, &d, DW_AT_COMP_DIR).unwrap_or_default(),
                dwo_id: u.dwo_id.or_else(|| Self::uint(&u, &d, DW_AT_GNU_DWO_ID))?,
            })
        };
        // (By the index, which what reads the units after needs too.)
        self.index().units.iter().filter_map(read).collect()
    }

    /// Adds a split file: a `.dwo`, or a `.dwp` package of them. Its
    /// split units whose skeletons this file has (and not yet given a
    /// split unit) are read as theirs; others are left out.
    ///
    /// # Errors
    ///
    /// If `data` isn't an object file with split DWARF, a package's index
    /// is damaged, or there are too many split files.
    pub fn add_split(&mut self, data: &'data [u8]) -> Result<()> {
        let image = AnyImage::parse(data)?;
        let sections = debug_sections(&image, true);
        if sections.get(Kind::Info).is_none() {
            return Err(Error::new(
                ErrorKind::BadMagic,
                0,
                "split DWARF (no .debug_info.dwo)",
            ));
        }
        let mut rows: Option<Vec<Row>> = None;
        for index in [Kind::CuIndex, Kind::TuIndex] {
            if let Some(d) = sections.get(index) {
                let r = package_rows(d, image.endian()).ok_or_else(|| {
                    Error::new(ErrorKind::Malformed, 0, "split DWARF package index")
                })?;
                rows.get_or_insert_with(Vec::new).extend(r);
            }
        }
        if let Some(rows) = &mut rows {
            rows.sort_unstable_by_key(|r| (r.types, r.start));
        }
        if self.splits.len() >= MAX_FILES {
            return Err(Error::new(
                ErrorKind::Unsupported,
                0,
                "too many split DWARF files",
            ));
        }
        let more = ranges_budget(0, &sections);
        let left = self.ranges_left.load(Ordering::Relaxed);
        self.ranges_left
            .store(left.saturating_add(more), Ordering::Relaxed);
        self.splits.push(Split {
            sections,
            rows,
            map: None,
            library: String::new(),
            object: String::new(),
        });
        self.index = OnceCell::new();
        self.parents = OnceCell::new();
        self.functions = OnceCell::new();
        Ok(())
    }
}
