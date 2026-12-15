//! Libraries: where they're found, what they have, and the order they're
//! searched in.

use super::Linker;
use super::input::{LoadedKind, cannot_open_input, load, map};
use super::prefetch::Parsed;
use crate::config::NoDefaultLib;
use crate::diagnostic::{Code, Diagnostic};
use crate::index::GlobalId;
use std::path::{Path, PathBuf};
use turbonop_archive::Archive;
use turbonop_hash::{Map, Set};

/// A default library that can't be opened, or isn't a library: an error
/// only once the search comes to it with a name still undefined.
pub(super) struct Unopened {
    /// Its name's stem ([`lib_stem`]).
    stem: String,
    /// Its place among the default libraries ([`Library::order`]).
    order: u32,
    /// Why it couldn't be opened.
    pub error: Diagnostic,
}

/// What the search comes to: a library, or where one would be (each by its
/// index).
#[derive(Clone, Copy)]
pub(super) enum Searched {
    /// One of the libraries.
    Library(usize),
    /// One of the default libraries that couldn't be opened.
    Unopened(usize),
}

/// A library being searched.
pub(super) struct Library {
    /// A default library (`/DEFAULTLIB`), searched after the command
    /// line's: its name's stem ([`lib_stem`]).
    pub default: Option<String>,
    /// A default library's name as given, for a repro case: noted once the
    /// search comes to it, as link.exe opens it only then.
    pub unread: Option<String>,
    /// Its place in the search, among its kind (the command line's or the
    /// default libraries): when it was added, or when the command line
    /// named it (a default library the command line names later is the
    /// command line's, where it names it, as link.exe searches it).
    order: u32,
    /// Where it is.
    pub path: PathBuf,
    /// Its contents.
    pub archive: Archive<'static>,
    /// Each symbol's member (its header's offset), the first member that
    /// defines it.
    pub index: LibraryIndex,
    /// The members loaded (their headers' offsets).
    pub loaded: Set<u64>,
    /// The names whose lookups loaded its members (their globals), with
    /// the members (their headers' offsets), in order: what a patch needs
    /// to know whether a name now another member's first would have taken
    /// another member.
    pub found_by: Vec<(GlobalId, u64)>,
    /// Members parsed ahead and not loaded (yet): kept from walk to walk,
    /// so that none is parsed twice.
    pub parsed: Map<u64, Parsed>,
    /// Each member's place among those of its name (see
    /// [`File::member_ordinal`](super::file::File::member_ordinal)), by
    /// offset: worked out once a member is loaded.
    pub ordinals: Option<Map<u64, u32>>,
    /// The globals below this were looked up in its index by its last
    /// walk (every one pending then: a name not pending then isn't again,
    /// but as [`Linker::forget_lookups`] says): of them, only `found`'s
    /// are in it.
    pub looked_upto: usize,
    /// The names its last walk found in it whose members weren't loaded,
    /// with those members, by global.
    pub found: Vec<(GlobalId, u64)>,
}

/// The machine a library is for, as link.exe has it: that of the member of
/// its first symbol, in its index's order (the second linker member's, by
/// name). `None` if it has no index, or the member says none.
pub(super) fn library_machine(library: &Library) -> Option<turbonop_coff::Machine> {
    let first = library.archive.symbols().first()?.member;
    let member = library.archive.member_at_offset(first)?;
    let at = library.path.display().to_string();
    file_machine(member_bytes(&library.archive, &at, &member).ok()?)
}

/// The machine of an archive member or an input: an object's, an import
/// object's, a big object's or a `/GL` object's; `None` if it is none of those
/// or says none.
pub(super) fn file_machine(data: &[u8]) -> Option<turbonop_coff::Machine> {
    let u16_at = |o: usize| data.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    // (An anonymous header's machine is after its signature and version.)
    let m = if data.starts_with(&turbonop_coff::ANONYMOUS_SIGNATURE) {
        u16_at(core::mem::offset_of!(
            turbonop_coff::raw::AnonymousHeader,
            machine
        ))?
    } else {
        u16_at(0)?
    };
    Some(turbonop_coff::Machine(m)).filter(|&m| m != turbonop_coff::Machine::UNKNOWN)
}

/// A library's index (see [`Library`]): built on the pool from when the
/// library is added (while other files are read and added), until a walk
/// of it first needs it. (Not on a thread of its own: chrome.dll's 2,540
/// libraries made as many threads, each of whose heaps, left behind with
/// its index in it, kept memory no other thread reused.) A build not begun
/// when its library is given up (one never searched, or a link that
/// failed) is called off, one begun waited for: no thread reads an input
/// once the link is over (see `inputs::quiesce`).
pub(super) struct LibraryIndex {
    /// The build, until it is waited for.
    building: Option<turbonop_par::Task<turbonop_hash::Names<'static, u64>>>,
    /// The index, once built: each name's member.
    pub built: std::sync::Arc<turbonop_hash::Names<'static, u64>>,
}

impl LibraryIndex {
    /// Starts building `archive`'s index.
    fn start(archive: Archive<'static>) -> LibraryIndex {
        let building = turbonop_par::spawn(move || {
            let symbols = archive.symbols();
            // (The names hashed on every core; each found in the order
            // the index has them, the first member that defines a name
            // its.)
            let hashes = turbonop_par::map(&symbols, 4096, |s| turbonop_hash::name_hash(s.name));
            let mut index = turbonop_hash::Names::default();
            for (s, &hash) in symbols.iter().zip(&hashes) {
                index.get_or_insert_with(hash, s.name, || s.member);
            }
            index
        });
        LibraryIndex {
            building: Some(building),
            built: std::sync::Arc::default(),
        }
    }

    /// The index, once built (waited for, or built now).
    pub fn get(&mut self) -> &std::sync::Arc<turbonop_hash::Names<'static, u64>> {
        if let Some(task) = self.building.take() {
            self.built = std::sync::Arc::new(task.join());
        }
        &self.built
    }
}

/// Where a library member's bytes are: in the library (the file at
/// `library`) at the offset, or, a thin library's member, in its own file
/// (named against the library's directory, as lld-link has it), at 0; or,
/// a GNU thin archive's member of another archive, in that one.
pub(crate) fn member_file(
    archive: &Archive<'static>,
    library: &str,
    m: &turbonop_archive::Member<'static>,
) -> (PathBuf, u64) {
    if !archive.is_thin() {
        return (PathBuf::from(library), m.data_offset);
    }
    let path = PathBuf::from(Archive::thin_member_path(library, &m.name));
    let offset = m.origin.map_or(Some(0), |at| {
        let other = Archive::parse(map(&path).ok()?).ok()?;
        Some(other.member_at_offset(at)?.data_offset)
    });
    (path, offset.unwrap_or(0))
}

/// A library member's bytes: in the library (the file at `library`), or a
/// thin library's member's own ([`member_file`]). Its file missing is
/// LNK1181, as a missing input is.
pub fn member_bytes(
    archive: &Archive<'static>,
    library: &str,
    m: &turbonop_archive::Member<'static>,
) -> Result<&'static [u8], Diagnostic> {
    if !archive.is_thin() {
        return Ok(m.data);
    }
    let path = Archive::thin_member_path(library, &m.name);
    let data = map(Path::new(&path)).map_err(|_| cannot_open_input(&path))?;
    let Some(at) = m.origin else {
        return Ok(data);
    };
    Archive::parse(data)
        .ok()
        .and_then(|a| a.member_at_offset(at))
        .map(|m| m.data)
        .ok_or_else(|| {
            Diagnostic::error(
                Code::UNKNOWN_FILE_KIND,
                format!("no member at offset {at:#x}"),
            )
            .about(&path)
        })
}

/// `LIB`'s directories.
pub fn library_directories() -> Vec<PathBuf> {
    std::env::var_os("LIB")
        .map(|v| std::env::split_paths(&v).collect())
        .unwrap_or_default()
}

/// The longest library name [`Linker::add_default_lib`] lowers on the stack.
const LOWERED_ON_STACK: usize = 256;

/// A library's extension, as link.exe adds it to a name without one.
const LIBRARY_EXTENSION: &str = ".lib";

/// A library name's stem: lower case, without `.lib`.
pub(super) fn lib_stem(name: &str) -> String {
    let key = name.to_ascii_lowercase();
    key.strip_suffix(LIBRARY_EXTENSION)
        .unwrap_or(&key)
        .to_owned()
}

/// A library `name` as link.exe shows it: with `.lib`, if it has no
/// extension.
pub(super) fn with_lib(name: &str) -> String {
    if Path::new(name).extension().is_some() {
        name.to_owned()
    } else {
        format!("{name}{LIBRARY_EXTENSION}")
    }
}

/// A library an object's `/DISALLOWLIB` says the link shouldn't use.
pub(super) struct Disallowed {
    /// Its name's stem ([`lib_stem`]).
    pub stem: String,
    /// Its name as written.
    pub given: String,
    /// The object that says so.
    pub by: String,
    /// Whether the library was named (as a default library) only after the
    /// object said so: the warning is then about the object.
    pub named_after: bool,
}

/// Each member of `archive` (by its header's offset): its place among its
/// members of its name, in the archive's order (see
/// [`crate::resolve::File::member_ordinal`]).
pub fn member_ordinals(archive: &turbonop_archive::Archive<'_>) -> Map<u64, u32> {
    let mut seen: Map<std::borrow::Cow<'_, [u8]>, u32> = Map::default();
    archive
        .files()
        .map(|m| {
            let n = seen.entry(m.name).or_insert(0);
            let ordinal = *n;
            *n += 1;
            (m.header_offset, ordinal)
        })
        .collect()
}

impl Linker {
    /// Finds the library `name` names: as given, then in each `/LIBPATH`,
    /// then in each of `LIB`'s directories; `.lib` added if it has no
    /// extension.
    pub fn find_library(&self, name: &str) -> Option<PathBuf> {
        let mut file = PathBuf::from(name);
        if file.extension().is_none() {
            file.set_extension("lib");
        }
        if file.is_file() {
            return Some(file);
        }
        if file.is_absolute() {
            return None;
        }
        self.config
            .lib_paths
            .iter()
            .chain(&self.lib_directories)
            .map(|dir| dir.join(&file))
            .find(|p| p.is_file())
    }

    /// Adds default library `name` (`/DEFAULTLIB`'s, the command line's or
    /// an object's) to those searched: once, and not one `/NODEFAULTLIB`
    /// leaves out or that is an input already. One that can't be opened is
    /// an error only when the search comes to it.
    pub fn add_default_lib(&mut self, name: &str) {
        // (Lowered on the stack: every object names its libraries again.)
        let mut buf = [0u8; LOWERED_ON_STACK];
        let lowered;
        let key: &str = match buf.get_mut(..name.len()) {
            Some(b) => {
                b.copy_from_slice(name.as_bytes());
                b.make_ascii_lowercase();
                // (ASCII lowered in UTF-8 is still UTF-8.)
                std::str::from_utf8(b).unwrap_or_else(|_| unreachable!())
            }
            None => {
                lowered = name.to_ascii_lowercase();
                &lowered
            }
        };
        let stem = key.strip_suffix(LIBRARY_EXTENSION).unwrap_or(key);
        // (Seen already, as most are, object after object: nothing more
        // to do, whatever /NODEFAULTLIB says now.)
        if self.default_libs_seen.contains(stem) {
            return;
        }
        match &self.config.no_default_lib {
            NoDefaultLib::All => return,
            NoDefaultLib::These(list)
                if list.iter().any(|n| {
                    n == key || n.strip_suffix(LIBRARY_EXTENSION).unwrap_or(n) == stem
                }) =>
            {
                return;
            }
            _ => {}
        }
        let stem = stem.to_owned();
        self.default_libs_seen.insert(stem.clone());
        self.default_lib_names
            .insert(stem.clone(), name.trim_matches('"').to_owned());
        // (A library of its file name given already, by any path, is it:
        // an input, before or after the object that names it, or one
        // added, as link.exe and lld have it.)
        // (Compared without case and without a `.lib`, none copied.)
        let same_stem = |p: &Path, wanted: &str| {
            p.file_name().is_some_and(|f| {
                let f = f.to_string_lossy();
                let f = match f.len().checked_sub(LIBRARY_EXTENSION.len()) {
                    Some(n)
                        if f.is_char_boundary(n)
                            && f[n..].eq_ignore_ascii_case(LIBRARY_EXTENSION) =>
                    {
                        &f[..n]
                    }
                    _ => &f[..],
                };
                f.eq_ignore_ascii_case(wanted)
            })
        };
        let wanted = Path::new(name).file_name().map(|f| {
            let f = f.to_string_lossy().to_ascii_lowercase();
            f.strip_suffix(LIBRARY_EXTENSION)
                .map_or(f.clone(), str::to_owned)
        });
        if let Some(wanted) = wanted
            && (self
                .config
                .inputs
                .iter()
                .any(|i| same_stem(Path::new(i), &wanted))
                || self.libraries.iter().any(|l| same_stem(&l.path, &wanted)))
        {
            return;
        }
        let disallowed = self.disallowed.iter_mut().find(|d| d.stem == stem);
        let already_disallowed = disallowed.is_some();
        if let Some(d) = disallowed {
            d.named_after = true;
        }
        // (Opened now, for its index to be made meanwhile; link.exe opens
        // it when the search comes to it.)
        let opened = match self.find_library(name) {
            Some(path) => self.open_library(path, Some(&stem)),
            None => Err(Diagnostic::error(
                Code::CANNOT_OPEN_FILE,
                format!("cannot open file '{}'", with_lib(name)),
            )),
        };
        match opened {
            Ok(lib) => {
                if self.config.found.reads.is_some() {
                    self.libraries[lib].unread = Some(name.to_owned());
                }
            }
            // (One disallowed already, link.exe opens as it is named.)
            Err(error) if already_disallowed => self.errors.push(error),
            Err(error) => {
                let order = self.next_library_order;
                self.next_library_order += 1;
                self.unopened.push(Unopened { stem, order, error });
            }
        }
    }

    /// The libraries in the order they are searched: the command line's,
    /// then the default libraries, each in their order. Without those a
    /// `/NODEFAULTLIB` rules out, though an object says so after another
    /// named them.
    pub fn search_order(&self) -> Vec<Searched> {
        let ruled_out = |stem: &str| match &self.config.no_default_lib {
            NoDefaultLib::None => false,
            NoDefaultLib::All => true,
            NoDefaultLib::These(list) => list.iter().any(|n| lib_stem(n) == stem),
        };
        let mut order: Vec<((bool, u32), Searched)> = Vec::new();
        for (i, l) in self.libraries.iter().enumerate() {
            if !l.default.as_deref().is_some_and(ruled_out) {
                order.push(((l.default.is_some(), l.order), Searched::Library(i)));
            }
        }
        for (i, u) in self.unopened.iter().enumerate() {
            if !ruled_out(&u.stem) {
                order.push(((true, u.order), Searched::Unopened(i)));
            }
        }
        order.sort_by_key(|&(place, _)| place);
        order.into_iter().map(|(_, what)| what).collect()
    }

    /// Adds the command line's library at `path` to those searched (once);
    /// its index in `libraries`, if it could be read.
    pub fn add_library(&mut self, path: PathBuf) -> Option<usize> {
        match self.open_library(path, None) {
            Ok(lib) => Some(lib),
            Err(e) => {
                self.errors.push(e);
                None
            }
        }
    }

    /// Adds the library at `path` to those searched, once (`default`: a
    /// default library, of that stem); its index in `libraries`.
    fn open_library(&mut self, path: PathBuf, default: Option<&str>) -> Result<usize, Diagnostic> {
        let key = path.to_string_lossy().to_ascii_lowercase();
        let order = self.next_library_order;
        self.next_library_order += 1;
        if self.library_paths.contains(&key) {
            let same = |l: &Library| path.as_os_str().eq_ignore_ascii_case(l.path.as_os_str());
            if let Some(i) = self.libraries.iter().position(same) {
                if default.is_none() && self.libraries[i].default.is_some() {
                    self.libraries[i].default = None;
                    self.libraries[i].order = order;
                }
                return Ok(i);
            }
        }
        let data = map(&path).map_err(|e| {
            Diagnostic::error(
                Code::CANNOT_OPEN_FILE,
                format!("cannot open file '{}': {e}", path.display()),
            )
        })?;
        let archive = Archive::parse(data).map_err(|e| {
            Diagnostic::error(
                Code::UNKNOWN_FILE_KIND,
                format!("not a file of a known kind, or a damaged one ({e})"),
            )
            .about(&path.display().to_string())
        })?;
        self.library_paths.insert(key);
        self.libraries.push(Library {
            order,
            path,
            archive,
            index: LibraryIndex::start(archive),
            loaded: Set::default(),
            found_by: Vec::new(),
            parsed: Map::default(),
            looked_upto: 0,
            found: Vec::new(),
            ordinals: None,
            default: default.map(str::to_owned),
            unread: None,
        });
        Ok(self.libraries.len() - 1)
    }

    /// Whether `/WHOLEARCHIVE` takes all of the library `lib` (an input,
    /// named `given` on the command line): `/WHOLEARCHIVE` alone, or a
    /// `/WHOLEARCHIVE:lib` that names it and no input before it. As
    /// link.exe has it, each `/WHOLEARCHIVE:lib` is one library: with a
    /// directory, the one at that path; a file name alone, the first input
    /// of that name. (One no input is: added after them.)
    pub fn whole(&mut self, given: &str, lib: usize) -> bool {
        let path = self.libraries[lib].path.clone();
        self.whole_taken
            .resize(self.config.whole_archive.len(), None);
        let mut whole = false;
        for (k, w) in self.config.whole_archive.iter().enumerate() {
            let Some(w) = w else {
                whole = true;
                continue;
            };
            if self.whole_taken[k].is_none_or(|t| t == lib) && Self::names_library(w, given, &path)
            {
                self.whole_taken[k] = Some(lib);
                whole = true;
            }
        }
        whole
    }

    /// Whether `/WHOLEARCHIVE:w` names the library at `path` (given as
    /// `given`): with a directory, by the path, made absolute (`.` and `..`
    /// resolved), letters' case aside; a file name alone, by its file name.
    fn names_library(w: &str, given: &str, path: &Path) -> bool {
        if w.eq_ignore_ascii_case(given) {
            return true;
        }
        let named = Path::new(w);
        let has_directory = named.parent().is_some_and(|d| !d.as_os_str().is_empty());
        if !has_directory {
            return path
                .file_name()
                .is_some_and(|f| f.eq_ignore_ascii_case(named.as_os_str()));
        }
        let absolute = |p: &Path| {
            std::path::absolute(p)
                .unwrap_or_else(|_| p.to_path_buf())
                .to_string_lossy()
                .to_ascii_lowercase()
        };
        absolute(named) == absolute(path)
    }

    /// Loads every member of library `lib` (`/WHOLEARCHIVE`), in order,
    /// as its members are when the search takes them.
    pub fn load_whole(&mut self, lib: usize) {
        let library = &self.libraries[lib];
        let path = library.path.display().to_string();
        let archive = library.archive;
        let members: Vec<(u64, String, turbonop_archive::Member<'static>)> = archive
            .files()
            .filter(|m| !library.loaded.contains(&m.header_offset))
            .map(|m| {
                let name = format!("{path}({})", String::from_utf8_lossy(&m.name));
                (m.header_offset, name, m)
            })
            .collect();
        let start = std::time::Instant::now();
        let parsed = turbonop_par::map(&members, 8, |(_, name, m)| {
            member_bytes(&archive, &path, m).and_then(|data| load(data, name))
        });
        self.member_time += start.elapsed();
        for ((offset, name, _), r) in members.into_iter().zip(parsed) {
            // (An import is left to the search: link.exe loads only those
            // something refers to.)
            if matches!(r, Ok(LoadedKind::Import(_))) {
                continue;
            }
            self.libraries[lib].loaded.insert(offset);
            match r {
                Ok(kind) => {
                    self.loading_from = Some(crate::n32(lib));
                    self.loading_member = Some(offset);
                    self.add(name, kind);
                    self.loading_from = None;
                }
                Err(e) => self.errors.push(e),
            }
        }
    }

    /// Loads all of each library `/WHOLEARCHIVE` takes that isn't yet, the
    /// inputs being added: those it takes are the options' first
    /// `from_options`, then the directives'.
    pub fn load_whole_archives(&mut self, from_options: usize) {
        // A `/WHOLEARCHIVE` an object's directive gave: all of the libraries
        // given, those read before it too.
        let whole_archive = self.config.whole_archive.clone();
        if whole_archive[from_options..].contains(&None) {
            for lib in 0..self.libraries.len() {
                if self.libraries[lib].default.is_none() {
                    self.load_whole(lib);
                }
            }
        }
        // A `/WHOLEARCHIVE:lib` no input is: one, after them.
        self.whole_taken.resize(whole_archive.len(), None);
        for (k, w) in whole_archive.into_iter().enumerate() {
            let Some(w) = w else { continue };
            if self.whole_taken[k].is_some() {
                continue;
            }
            match self.find_library(&w) {
                Some(p) => {
                    if let Some(reads) = &self.config.found.reads {
                        reads.note(crate::reads::Read::WholeArchive {
                            given: w.clone(),
                            path: p.clone(),
                        });
                    }
                    if let Some(lib) = self.add_library(p) {
                        self.load_whole(lib);
                    }
                }
                // (link.exe's LNK1356, the name with `.lib` if it has no
                // extension.)
                None => {
                    self.errors.push(Diagnostic::error(
                        Code::WHOLE_ARCHIVE_NOT_FOUND,
                        format!(
                            "/WHOLEARCHIVE names `{}', which isn't among the libraries",
                            with_lib(&w)
                        ),
                    ));
                }
            }
        }
    }
}
