//! `/DEBUG`: the PDB, from the objects' debug information (`.debug$S`
//! symbols and lines, `.debug$T` types, type servers' PDBs for `/Zi`,
//! precompiled headers' `.debug$P` for `/Yu`), the image's layout, and its
//! public symbols. Each object's debug sections are relocated and its
//! module built on its own core; the types are merged on every core
//! (`turbonop_pdb_write::merge`).

use crate::diagnostic::{Code, Diagnostic};
use crate::ilk::{Ilk, kind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use turbonop_codeview::types::leaf;
use turbonop_pdb_write::dbi::ModuleFiles;
use turbonop_pdb_write::dbi::{Contrib, ModuleInfo, debug_stream};
/// A public, its name borrowed from the (lasting) inputs where it can be.
type Public = turbonop_pdb_write::gsi::Public<'static>;
use turbonop_pdb_write::merge::{self, IndexMap, Source, SourceOrPrehashed};
use turbonop_pdb_write::module::ModuleStream;
use turbonop_pdb_write::{Input, StreamBytes, StringTable};

use crate::layout::{ChunkKind, Layout};
use crate::object::{Object, Selection, SymbolKind, scn};
use crate::pdb_units::{Unit, Units};
use crate::resolve::{Def, FileKind, IdataPiece, Resolved};
use crate::write::{Image, Patch, PatchList};
use std::borrow::Cow;

/// The PDB's path: `/PDB`, or the output's with `.pdb`.
pub fn pdb_path(r: &Resolved, out: &Path) -> PathBuf {
    r.config
        .pdb
        .clone()
        .unwrap_or_else(|| out.with_extension("pdb"))
}

/// link.exe's LNK1201, about the PDB (or stripped PDB) at `path`.
pub(crate) fn cannot_write(path: &Path) -> crate::diagnostic::Diagnostic {
    crate::diagnostic::Diagnostic::error(
        Code::CANNOT_WRITE_PDB,
        format!(
            "can't write the PDB '{}': is the disk full, the path wrong, or the file protected?",
            full_path(&path.to_string_lossy())
        ),
    )
}

/// Whether a PDB may be written to `path`: not over a file that is
/// something else, as link.exe refuses. (One whose start isn't written yet,
/// as a link that was stopped leaves it, is written over.)
pub(crate) fn may_write_over(path: &Path) -> bool {
    use std::io::Read;
    const MAGIC: &[u8] = b"Microsoft C/C++ ";
    let Ok(mut file) = std::fs::File::open(path) else {
        return true;
    };
    let mut start = [0u8; MAGIC.len()];
    match file.read_exact(&mut start) {
        Ok(()) => start == MAGIC || start == [0; MAGIC.len()],
        // (An empty file: nothing to lose.)
        Err(_) => file.metadata().is_ok_and(|m| m.len() == 0),
    }
}

/// The path the image names: `/PDBALTPATH` (with `%_PDB%` and `%_EXT%`
/// expanded), or the PDB's absolute path.
pub fn image_pdb_name(r: &Resolved, pdb: &Path) -> Vec<u8> {
    let abs = std::path::absolute(pdb).unwrap_or_else(|_| pdb.to_path_buf());
    match &r.config.pdb_alt_path {
        Some(alt) => {
            let file = pdb
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let ext = pdb
                .extension()
                .map(|n| format!(".{}", n.to_string_lossy()))
                .unwrap_or_default();
            alt.replace("%_PDB%", &file)
                .replace("%_EXT%", &ext)
                .into_bytes()
        }
        None => abs.to_string_lossy().into_owned().into_bytes(),
    }
}

/// Whether an object's section is debug information that stays: a
/// `.debug$S` not a COMDAT's, or one whose COMDAT is in the image.
fn kept_debug(object: &Object, placed: &dyn Fn(usize) -> bool, s: usize) -> bool {
    match object.sections[s].comdat {
        Some(Selection::Associative(parent)) => placed(parent as usize),
        Some(_) => false,
        None => true,
    }
}

/// Whether an object has type records in a form none of Visual C++'s
/// signatures names.
fn unknown_types(unit: &Unit<'_>) -> bool {
    let FileKind::Object { object, .. } = &unit.file.kind else {
        return false;
    };
    unit.section_named(object, b".debug$T").is_some_and(|s| {
        let data = s.data(object);
        !data.is_empty()
            && !matches!(
                data.first_chunk().map(|b| u32::from_le_bytes(*b)),
                Some(1 | 2 | 4)
            )
    })
}

/// LNK4209, about object `name`.
fn damaged_debug_info(name: &str) -> Diagnostic {
    let message = "debug information is damaged, and left out from there on";
    Diagnostic::warning(Code::DAMAGED_DEBUG_INFORMATION, message.to_owned()).about(name)
}

/// Section `s` of an object: its bytes, its patches added to a list.
type Relocated<'a> = dyn Fn(usize, &mut Vec<Patch>) -> Cow<'static, [u8]> + 'a;

/// An object's debug information (its sections `of`): its `.debug$S` sections the link keeps
/// (`placed`: whether a section is in the image), each relocated
/// (`relocated`: its bytes, and patches that relocate them), and their
/// subsections; and its kept `.debug$F` sections' FPO records (x86's),
/// relocated.
/// (With `later` (object `f`'s), its `.debug$S` sections' patches are
/// made once its module is built ([`ObjectDebug::relocated`]), not held
/// for every object at once: chrome.dll's are 0.7 GB.)
fn object_debug(
    object: &Object,
    of: impl Iterator<Item = usize>,
    placed: &dyn Fn(usize) -> bool,
    relocated: &Relocated<'_>,
    later: Option<u32>,
) -> ObjectDebug {
    let mut subs = Vec::new();
    let mut sections = Vec::new();
    let mut patches = Vec::new();
    let mut fpo = Vec::new();
    let mut cut_off = Vec::new();
    for s in of {
        let sec = &object.sections[s];
        if sec.name(object) == b".debug$F" && kept_debug(object, placed, s) {
            // (Its whole records, relocated where they're put: not copied
            // first.)
            // (Its patches wanted only here: taken off after.)
            let first = patches.len();
            let data = relocated(s, &mut patches);
            let at = fpo.len();
            fpo.extend_from_slice(&data[..data.len() / 16 * 16]);
            PatchList(&patches[first..]).apply(0, &mut fpo[at..]);
            patches.truncate(first);
        } else if sec.name(object) == b".debug$S" && kept_debug(object, placed, s) {
            // (The subsections are ranges of it, not copies; relocations
            // change none of their kinds or lengths.)
            let first = crate::n32(patches.len());
            let data = match later {
                Some(_) => Cow::Borrowed(object.sections[s].data(object)),
                None => relocated(s, &mut patches),
            };
            let at = sections.len();
            let mut whole = Subsections::of(&data);
            subs.extend(whole.by_ref().map(|(kind, range)| (kind, at, range)));
            if whole.cut_off {
                cut_off.push(at);
            }
            let origin = later.map(|f| (f, crate::n32(s)));
            sections.push((data, first..crate::n32(patches.len()), origin));
        }
    }
    ObjectDebug {
        sections,
        patches,
        subsections: subs,
        fpo,
        cut_off,
    }
}

/// `DEBUG_S_*` subsection kinds.
pub mod sub {
    pub const SYMBOLS: u32 = 0xF1;
    pub const LINES: u32 = 0xF2;
    pub const STRINGS: u32 = 0xF3;
    pub const CHECKSUMS: u32 = 0xF4;
    pub const FRAMEDATA: u32 = 0xF5;
    pub const INLINEE_LINES: u32 = 0xF6;
    pub const CROSS_IMPORTS: u32 = 0xF7;
    pub const CROSS_EXPORTS: u32 = 0xF8;
    pub const IGNORE: u32 = 0x8000_0000;
}

/// The subsections of an object's debug section, in order: each one's kind,
/// and where it is in the section.
/// (A C7 or C11 section, signature 1 or 2, is its symbol records alone,
/// as an import library's descriptor objects have them: taken as one
/// symbols subsection.)
struct Subsections<'a> {
    data: &'a [u8],
    /// Where the next one is.
    at: usize,
    /// Whether what is at `at` is all one symbols subsection.
    symbols_alone: bool,
    /// Once they have all been given: whether the section goes on after
    /// them, with one that runs past its end or something that isn't one
    /// (or the section is of no known signature, and has none).
    cut_off: bool,
}

impl Subsections<'_> {
    fn of(data: &[u8]) -> Subsections<'_> {
        let signature = data.first_chunk().map(|b| u32::from_le_bytes(*b));
        let known = matches!(signature, Some(1 | 2 | 4));
        Subsections {
            data,
            at: if known { 4 } else { data.len() },
            symbols_alone: matches!(signature, Some(1 | 2)),
            cut_off: !known && !data.is_empty(),
        }
    }
}

impl Iterator for Subsections<'_> {
    type Item = (u32, std::ops::Range<usize>);

    fn next(&mut self) -> Option<Self::Item> {
        if self.symbols_alone {
            self.symbols_alone = false;
            let from = std::mem::replace(&mut self.at, self.data.len());
            return Some((sub::SYMBOLS, from..self.data.len()));
        }
        while self.at < self.data.len() {
            let u32_at = |at: usize| turbonop_core::u32_le_at(self.data, at);
            let whole = u32_at(self.at)
                .zip(u32_at(self.at + 4))
                .map(|(kind, len)| (kind, self.at + 8..self.at + 8 + len as usize))
                .filter(|(_, range)| range.end <= self.data.len());
            let Some((kind, range)) = whole else {
                self.cut_off = true;
                self.at = self.data.len();
                return None;
            };
            self.at = range.end.next_multiple_of(4);
            if kind & sub::IGNORE == 0 {
                return Some((kind, range));
            }
        }
        None
    }
}

/// The most modules a PDB can have: each is known by a 16-bit number, and
/// its stream by another, beside the PDB's other streams (under 32).
const MOST_MODULES: usize = 0xFFFF - 32;

/// LNK1318, if `count` modules are more than a PDB can have.
fn too_many_modules(count: usize) -> Option<Diagnostic> {
    (count > MOST_MODULES).then(|| {
        Diagnostic::error(
            Code::TOO_MANY_MODULES,
            format!("too many objects for a PDB: {count} modules, of {MOST_MODULES} at most"),
        )
    })
}

/// How many objects' modules are built at once (see `build`'s step 4).
const MODULE_BATCH: usize = 4096;

/// Module streams written into the PDB's file a batch at a time, as each
/// batch is finished, on a thread of its own (on every core: modules
/// placed one after another written together), their records then given
/// back. The next batch waits only if the one before last isn't written.
///
/// Dropped, it waits for its thread too: a link that ends early then leaves
/// nobody writing the file it removes.
struct ModuleWriter {
    /// (Until [`ModuleWriter::finish`] or the drop.)
    send: Option<std::sync::mpsc::SyncSender<Vec<(turbonop_pdb_write::msf::Placed, ModuleStream)>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ModuleWriter {
    fn start(out: turbonop_pdb_write::AheadHandle) -> ModuleWriter {
        let (send, take) = std::sync::mpsc::sync_channel::<
            Vec<(turbonop_pdb_write::msf::Placed, ModuleStream)>,
        >(1);
        let thread = std::thread::spawn(move || {
            while let Ok(batch) = take.recv() {
                let chunks: Vec<&[(turbonop_pdb_write::msf::Placed, ModuleStream)]> =
                    batch.chunks(16).collect();
                turbonop_par::map(&chunks, 1, |c| {
                    let pieces: Vec<_> = c.iter().map(|(p, s)| (*p, s.pieces())).collect();
                    let streams: Vec<_> = pieces.iter().map(|(p, b)| (*p, &b[..])).collect();
                    out.write_consecutive(&streams);
                });
            }
        });
        ModuleWriter {
            send: Some(send),
            thread: Some(thread),
        }
    }

    /// Sends the streams placed among `modules` to be written: each then
    /// noted as written, where it was placed.
    fn send(&self, modules: &mut [(ModuleInfo, Option<ModuleStreamDone>)]) {
        let mut batch = Vec::new();
        for (_, s) in modules {
            if let Some(ModuleStreamDone::Ahead(..)) = s
                && let Some(ModuleStreamDone::Ahead(st, p)) = s.take()
            {
                *s = Some(ModuleStreamDone::Placed(p));
                batch.push((p, st));
            }
        }
        if let Some(send) = &self.send
            && !batch.is_empty()
        {
            // (The writer gone (it panicked): its panic is passed on by
            // `finish`.)
            let _ = send.send(batch);
        }
    }

    /// Waits for every batch sent to be written.
    fn finish(mut self) {
        if let Err(e) = self.ended() {
            std::panic::resume_unwind(e);
        }
    }

    /// Sends no more, and waits for the thread.
    fn ended(&mut self) -> std::thread::Result<()> {
        self.send = None;
        self.thread
            .take()
            .map_or(Ok(()), std::thread::JoinHandle::join)
    }
}

impl Drop for ModuleWriter {
    fn drop(&mut self) {
        let _ = self.ended();
    }
}

/// A module's stream as the PDB's modules are gathered: its bytes, or its
/// records still to be put together (on every core, once all are
/// gathered).
enum ModuleStreamDone {
    Bytes(Vec<u8>),
    Stream(turbonop_pdb_write::module::ModuleStream),
    /// To be written into the PDB's file where it was placed.
    Ahead(
        turbonop_pdb_write::module::ModuleStream,
        turbonop_pdb_write::msf::Placed,
    ),
    /// Written into the PDB's file.
    Placed(turbonop_pdb_write::msf::Placed),
}

/// A precompiled header's signature: its `.debug$P` records'
/// `LF_ENDPRECOMP`'s.
pub(crate) fn header_signature(recs: &[&[u8]]) -> Option<u32> {
    let end = recs.iter().find(|x| kind_of(x) == 0x0014)?;
    (end.len() >= 8).then(|| u32::from_le_bytes([end[4], end[5], end[6], end[7]]))
}

/// The whole records of a `.debug$T` or `.debug$P` section.
pub(crate) fn type_records(data: &'static [u8]) -> Vec<&'static [u8]> {
    let records = merge::ObjectRecords::of_section(data);
    let mut out = Vec::with_capacity(records.len());
    out.extend(records.iter());
    out
}

fn kind_of(rec: &[u8]) -> u16 {
    u16::from_le_bytes([rec[2], rec[3]])
}

/// The name an object was compiled to, as it says itself (its
/// `S_OBJNAME`'s: the first of its symbol records).
fn compiled_as(object: &crate::object::Object) -> Option<&'static [u8]> {
    /// `S_OBJNAME`: its length, kind and signature, then its name.
    const OBJNAME: u16 = 0x1101;
    object
        .sections
        .iter()
        .filter(|s| s.name(object) == b".debug$S")
        .find_map(|s| {
            let data = s.data(object);
            let (_, range) = Subsections::of(data).find(|(kind, _)| *kind == sub::SYMBOLS)?;
            let records = &data[range];
            let len = usize::from(u16::from_le_bytes(*records.first_chunk()?));
            let record = records.get(..2 + len).filter(|r| r.len() >= 8)?;
            let name = &record[8..];
            (kind_of(record) == OBJNAME)
                .then(|| &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())])
        })
}

/// A precompiled header: its signature, the name its object was compiled to,
/// and its records.
type SignedHeader<'a> = (u32, &'a [u8], std::sync::Arc<[&'static [u8]]>);

/// The link's precompiled headers, by signature. Where several have one
/// signature, the name each one's object was compiled to tells them apart,
/// as the objects that use it give it (in any case), as link.exe does. (A
/// header alone of its signature is the one, whatever its name: link.exe
/// wants the name to match then, too.)
#[derive(Default)]
struct Headers {
    /// Each signature's: each one's key (its signature; or, for one after
    /// another of that signature, a number no signature has) and its
    /// object's name, in lower case.
    of_signature: turbonop_hash::Map<u32, Vec<(u32, Vec<u8>)>>,
    /// The signatures several have.
    shared: turbonop_hash::Set<u32>,
    /// Their records, by their keys.
    records: turbonop_hash::Map<u32, std::sync::Arc<[&'static [u8]]>>,
}

impl Headers {
    /// Those of `all`. (Two of one signature and name are one, made twice:
    /// the last.)
    fn of(all: Vec<SignedHeader<'_>>) -> Headers {
        let taken: turbonop_hash::Set<u32> = all.iter().map(|h| h.0).collect();
        let mut unused = (0..=u32::MAX).filter(|k| !taken.contains(k));
        let mut headers = Headers::default();
        for (signature, name, records) in all {
            let name = name.to_ascii_lowercase();
            let same = headers.of_signature.entry(signature).or_default();
            if !same.is_empty() {
                headers.shared.insert(signature);
            }
            let key = match same.iter().find(|(_, n)| *n == name) {
                Some(&(key, _)) => key,
                None => {
                    let key = if same.is_empty() {
                        signature
                    } else {
                        unused.next().expect("fewer headers than numbers")
                    };
                    same.push((key, name));
                    key
                }
            };
            headers.records.insert(key, records);
        }
        headers
    }

    /// The key of the one of `signature` whose object was compiled to
    /// `name`.
    fn find(&self, signature: u32, name: &[u8]) -> Option<u32> {
        self.of_signature
            .get(&signature)?
            .iter()
            .find(|(_, n)| !self.shared.contains(&signature) || n.eq_ignore_ascii_case(name))
            .map(|&(key, _)| key)
    }

    /// Whether `key` is the only one of its signature (which it is, then).
    fn is_alone(&self, key: u32) -> bool {
        self.of_signature.contains_key(&key) && !self.shared.contains(&key)
    }
}

/// A precompiled header's records (an object's `.debug$P`'s), as slices:
/// one list, shared by the header and its users' sources; and its
/// signature (its `LF_ENDPRECOMP`'s), if it has one.
type Header = Option<(std::sync::Arc<[&'static [u8]]>, Option<u32>)>;

/// Each object's types: where they come from.
enum Types {
    /// No types.
    None,
    /// Its own records (and a precompiled header's), as source `n`.
    Source(usize),
    /// A type server's, source `n`.
    Server(usize),
    /// It has some, but they can't be had (a type server or a precompiled
    /// header's object not found, or not the one it was compiled with): its
    /// module is empty, as link.exe's, its symbols naming types the PDB
    /// doesn't have.
    Lost,
}

/// A file's path as link.exe names a module's object or library: absolute,
/// its separators as the system writes them (`LIB`'s
/// `...\Windows Kits\10\\lib\...`, as vcvars sets it, and a relative
/// `libs/x.lib` become what `GetFullPathNameW` makes of them). Elsewhere
/// its `.` and `..` are taken away as `GetFullPathNameW` takes them, by
/// the words alone (`std::path::absolute` keeps them off Windows).
pub fn full_path(path: &str) -> String {
    let Ok(p) = std::path::absolute(path) else {
        return path.to_owned();
    };
    #[cfg(not(windows))]
    let p = {
        use std::path::Component;
        let mut r = std::path::PathBuf::new();
        for c in p.components() {
            match c {
                Component::CurDir => {}
                Component::ParentDir => {
                    r.pop();
                }
                c => r.push(c),
            }
        }
        r
    };
    p.to_string_lossy().into_owned()
}

/// The library a member's file name (`x.lib(member.obj)`) names: the
/// longest prefix before a `(` that is a file (a library's path may hold
/// parentheses, `C:\Program Files (x86)\...`, and so may a member's name).
fn library_path(file_name: &str) -> Option<&str> {
    let member = file_name.strip_suffix(')')?;
    member
        .match_indices('(')
        .map(|(p, _)| &member[..p])
        .rfind(|lib| Path::new(lib).is_file())
}

/// Where a type server named `name` may be, for an object named
/// `object_path` (a library's member: `x.lib(member.obj)`), in the order
/// they are tried: the path it names; then the object's directory, or a
/// member's library's, where link.exe finds the Visual C++ libraries' type
/// servers (`LIBCMT.lib`'s members name
/// `F:\1\s\binaries\amd64ret\lib\amd64\libcmt.amd64.pdb`, which is beside
/// it); then the directory of the PDB the link writes (`pdb`).
fn server_candidates(
    name: &str,
    object_path: &str,
    member: bool,
    pdb: Option<&Path>,
) -> Vec<PathBuf> {
    let mut candidates = vec![PathBuf::from(name)];
    // (Its file name by either separator: the path is the compiler's
    // machine's, whatever this one's.)
    let file = file_name(name);
    if file.is_empty() {
        return candidates;
    }
    let object = if member {
        library_path(object_path)
    } else {
        Some(object_path)
    };
    for beside in [object.map(Path::new), pdb].into_iter().flatten() {
        if let Some(dir) = beside.parent() {
            candidates.push(dir.join(file));
        }
    }
    candidates
}

/// The file name of a Windows path, whatever this machine's are.
fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Records read where they lie, as slices: those the file holds whole are
/// its own bytes; the few copied (across a block boundary) are kept in one
/// arena.
fn in_place(records: Vec<std::borrow::Cow<'static, [u8]>>) -> Vec<&'static [u8]> {
    use std::borrow::Cow;
    let mut arena: Vec<u8> = Vec::new();
    let spans: Vec<Result<&'static [u8], (usize, usize)>> = records
        .into_iter()
        .map(|r| match r {
            Cow::Borrowed(b) => Ok(b),
            Cow::Owned(v) => {
                arena.extend_from_slice(&v);
                Err((arena.len() - v.len(), v.len()))
            }
        })
        .collect();
    let arena: &'static [u8] = Box::leak(arena.into_boxed_slice());
    spans
        .into_iter()
        .map(|s| s.unwrap_or_else(|(at, len)| &arena[at..at + len]))
        .collect()
}

/// A type server, read: where it was found, its age (an object it knows
/// less of than the object does names a later one), and its records.
struct Server {
    path: PathBuf,
    age: u32,
    source: Source<'static>,
}

/// The PDBs read that an object's types aren't in: each one's GUID, if it
/// could be read.
type UnusableServers = std::sync::Mutex<turbonop_hash::Map<PathBuf, Option<[u8; 16]>>>;

/// Reads the type server an object names (a `/Zi` object's
/// `LF_TYPESERVER2`): the first of its [`server_candidates`] with the GUID
/// the object gives (a PDB made again since has another, and its types
/// aren't the object's), each read from where a `/PDBMAP` sends it, if one
/// does. If there is none, link.exe's warning about the object, by the
/// last of them.
fn read_server(
    server: &turbonop_codeview::types::TypeServer<'_>,
    object_path: &str,
    member: bool,
    lookup: &crate::repro::ServerLookup<'_>,
    unusable: &UnusableServers,
) -> Result<Server, Diagnostic> {
    let known = || {
        unusable
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    let name = String::from_utf8_lossy(server.name).into_owned();
    let mut last = PathBuf::new();
    let mut problem = None;
    for candidate in server_candidates(&name, object_path, member, lookup.pdb) {
        last = lookup.mapped(candidate);
        if !last.is_file() {
            problem = None;
            continue;
        }
        let mismatched = Some((Code::PDB_WITHOUT_TYPES, "has no types for"));
        // (Not read again for each of the objects that name it.)
        match known().get(&last) {
            Some(Some(guid)) if *guid == server.guid => {}
            Some(Some(_)) => {
                problem = mismatched;
                continue;
            }
            Some(None) => {
                problem = Some((Code::CANNOT_READ_PDB, ""));
                continue;
            }
            None => {}
        }
        let read = crate::inputs::read(&last)
            .map_err(|e| e.to_string())
            .and_then(server_source);
        let guid = read.as_ref().ok().map(|s| s.0);
        if guid != Some(server.guid) {
            known().insert(last.clone(), guid);
        }
        match read {
            Ok((guid, age, source)) if guid == server.guid => {
                return Ok(Server {
                    path: last,
                    age,
                    source,
                });
            }
            Ok(_) => problem = mismatched,
            Err(_) => problem = Some((Code::CANNOT_READ_PDB, "")),
        }
    }
    let shown = full_path(&last.to_string_lossy());
    Err(match problem {
        None => {
            let object = crate::diagnostic::shown_name(object_path);
            no_debug_info(
                Code::PDB_NOT_FOUND,
                &format!(
                    "PDB '{}' isn't next to '{object}', nor at '{shown}'",
                    file_name(&name)
                ),
                object_path,
            )
        }
        Some((Code::CANNOT_READ_PDB, _)) => no_debug_info(
            Code::CANNOT_READ_PDB,
            &format!("can't read the PDB '{shown}'"),
            object_path,
        ),
        Some((code, what)) => no_debug_info(
            code,
            &format!("'{shown}' {what} the object that uses it"),
            object_path,
        ),
    })
}

/// link.exe's warning about an object whose types can't be had (`why`): it
/// is linked as if it had no debug information ([`Types::Lost`]).
fn no_debug_info(code: Code, why: &str, object_path: &str) -> Diagnostic {
    Diagnostic::warning(code, format!("{why}; its debug information is left out"))
        .about(object_path)
}

/// A type server's (`src`'s) kept hashes (`kept`), if it still begins with
/// the records they were of (their bytes' chunks' hashes the same); and
/// what it is now, for the next (its counts and chunks' hashes, the hashes
/// to come). Each chunk hashed once, on every core.
fn server_hashes_now<'k>(
    src: &Source<'_>,
    kept: Option<&'k crate::incremental::ServerHashes>,
) -> (
    Option<&'k crate::incremental::ServerHashes>,
    crate::incremental::ServerHashes,
) {
    use crate::incremental::SERVER_CHUNK;
    let Source::Pdb { types, ids, .. } = src else {
        return (None, crate::incremental::ServerHashes::default());
    };
    // (Records `range`'s bytes' hash.)
    let bytes = |r: &merge::Records<'_>, range: std::ops::Range<usize>| {
        let parts: Vec<&[u8]> = range.filter_map(|i| r.get(i)).collect();
        crate::incremental::stable_id(&parts)
    };
    let chunks = |r: &merge::Records<'_>| -> Vec<crate::incremental::Id> {
        let n = r.len();
        let starts: Vec<usize> = (0..n).step_by(SERVER_CHUNK).collect();
        turbonop_par::map_balanced(&starts, 1, |&s| bytes(r, s..n.min(s + SERVER_CHUNK)))
    };
    let now = crate::incremental::ServerHashes {
        counts: [crate::n32(types.len()), crate::n32(ids.len())],
        chunks: [chunks(types), chunks(ids)],
        hashes: [Vec::new(), Vec::new()],
        indices: [Vec::new(), Vec::new()],
    };
    // (Its whole chunks the same as now's; a last part chunk, hashed
    // again over just its records.)
    let begins_with =
        |r: &merge::Records<'_>, k: usize, kept: &crate::incremental::ServerHashes| {
            let count = kept.counts[k] as usize;
            let was = &kept.chunks[k];
            if count > r.len() || was.len() != count.div_ceil(SERVER_CHUNK) {
                return false;
            }
            let whole = count / SERVER_CHUNK;
            was[..whole] == now.chunks[k][..whole]
                && (whole == was.len() || bytes(r, whole * SERVER_CHUNK..count) == was[whole])
        };
    let valid = kept.filter(|k| begins_with(types, 0, k) && begins_with(ids, 1, k));
    (valid, now)
}

/// A type server (its bytes `data`): its GUID, its age, and as a merge's
/// source its TPI and IPI records, and its names.
fn server_source(data: &'static [u8]) -> Result<([u8; 16], u32, Source<'static>), String> {
    let pdb = turbonop_pdb::Pdb::parse(data).map_err(|e| e.to_string())?;
    let pdb: &'static turbonop_pdb::Pdb<'static> = Box::leak(Box::new(pdb));
    let (guid, age) = (pdb.info().guid(), pdb.info().age());
    // (Packed, 4 bytes a record; a PDB too large to pack, as slices.)
    let (types, ids) = match (pdb.packed_type_records(), pdb.packed_id_records()) {
        (Ok(types), Ok(ids)) => (
            merge::Records::Packed {
                file: data,
                records: types,
            },
            merge::Records::Packed {
                file: data,
                records: ids,
            },
        ),
        _ => (
            merge::Records::Slices(in_place(
                pdb.whole_type_records().map_err(|e| e.to_string())?,
            )),
            merge::Records::Slices(in_place(pdb.whole_id_records().map_err(|e| e.to_string())?)),
        ),
    };
    let source = Source::Pdb {
        types,
        ids,
        names: pdb.names().ok(),
    };
    Ok((guid, age, source))
}

/// A module, built: its stream, and what its finishing steps need.
struct Built {
    /// How many of its sections are cut off: nothing of them after that is
    /// in it.
    cut_off: usize,
    stream: ModuleStream,
    strings: Vec<u8>,
    checksums: Vec<u8>,
    frames: Vec<u8>,
    /// Copied from the last PDB: its checksums' and file statics'
    /// names are `/names`' offsets already.
    copied: bool,
    /// Copied: the last PDB's stream, and its symbols' and C13
    /// subsections' sizes (the stream kept as it is).
    old: Option<(u32, u32, u32)>,
    /// Copied: its globals as the last link kept them (its module's
    /// number now).
    kept_globals: Option<Vec<u8>>,
    /// Copied, its globals where they are in the last PDB (see
    /// `last_gsi`): `kept_globals` empty.
    in_gsi: bool,
}

/// What building a module looks up in the types: an id's function type
/// (LF_FUNC_ID's and LF_MFUNC_ID's: at 8), and whether a typedef names its
/// own tag; taken from the merged records when made (which then needn't
/// be kept: they're written and given back while the modules are built),
/// or, for those the merge knows by hash alone, the last PDB's (read one by
/// one, when wanted).
struct TypeLookups<'a> {
    /// How many types and ids the last PDB has ([`merge::Merged::known`]).
    known: [u32; 2],
    func_types: Vec<u32>,
    /// The merged types' tags' names' hashes.
    tags: merge::TypeTags,
    last_tpi: Option<turbonop_pdb::tpi::LazyTypeStream<'a, 'a>>,
    last_ipi: Option<turbonop_pdb::tpi::LazyTypeStream<'a, 'a>>,
}

impl<'a> TypeLookups<'a> {
    fn new(merged: &mut merge::Merged, last: Option<&'a turbonop_pdb::Msf<'a>>) -> TypeLookups<'a> {
        let func_types: Vec<u32> = turbonop_par::map(&merged.ids.offsets, 1 << 14, |&o| {
            let r = &merged.ids.records[o as usize..];
            let kind = u16::from_le_bytes([r[2], r[3]]);
            if matches!(kind, 0x1601 | 0x1602) && r.len() >= 12 {
                u32::from_le_bytes([r[8], r[9], r[10], r[11]])
            } else {
                0
            }
        });
        let stream = |n: u32| last.and_then(|m| turbonop_pdb::tpi::LazyTypeStream::new(m, n).ok());
        TypeLookups {
            known: merged.known,
            func_types,
            tags: std::mem::take(&mut merged.tags),
            last_tpi: stream(2),
            last_ipi: stream(4),
        }
    }

    /// Id `id`'s function type (0 if none).
    fn func_type(&self, id: u32) -> u32 {
        let Some(i) = id.checked_sub(0x1000) else {
            return 0;
        };
        match i.checked_sub(self.known[1]) {
            Some(i) => self.func_types.get(i as usize).copied().unwrap_or(0),
            None => self
                .last_ipi
                .as_ref()
                .and_then(|s| {
                    s.with_record(turbonop_codeview::types::TypeIndex(id), |r| {
                        (matches!(r.kind, 0x1601 | 0x1602) && r.data.len() >= 8).then(|| {
                            u32::from_le_bytes([r.data[4], r.data[5], r.data[6], r.data[7]])
                        })
                    })
                })
                .flatten()
                .unwrap_or(0),
        }
    }

    /// Whether global record `g` is kept: typedefs of a tag to its own name
    /// (`typedef enum X X`) aren't globals in link.exe's PDBs (the type has
    /// the name).
    fn wanted(&self, g: &[u8]) -> bool {
        if g.len() < 12 || u16::from_le_bytes([g[2], g[3]]) != 0x1108 {
            return true;
        }
        let ti = u32::from_le_bytes([g[4], g[5], g[6], g[7]]);
        let Some(i) = ti.checked_sub(0x1000) else {
            return true;
        };
        // (A known type: the last PDB's record, whole.)
        let Some(i) = i.checked_sub(self.known[0]) else {
            let name = &g[8..];
            let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())];
            let whole = self.last_tpi.as_ref().and_then(|s| {
                s.with_record(turbonop_codeview::types::TypeIndex(ti), |r| {
                    let mut w = Vec::with_capacity(4 + r.data.len());
                    w.extend_from_slice(&crate::n16(2 + r.data.len()).to_le_bytes());
                    w.extend_from_slice(&r.kind.to_le_bytes());
                    w.extend_from_slice(r.data);
                    w
                })
            });
            return whole.is_none_or(|w| {
                turbonop_pdb_write::streams::tag_name(&w).is_none_or(|n| n != name)
            });
        };
        // (Its name: up to its NUL, or all of it.)
        match self.tags.of(i as usize) {
            Some(hash) => {
                let name = &g[8..];
                let name = &name[..memchr::memchr(0, name).unwrap_or(name.len())];
                hash != merge::name_hash(name)
            }
            None => true,
        }
    }

    /// The records of `buffer` (a module's globals) kept (see
    /// [`TypeLookups::wanted`]).
    fn filtered(&self, buffer: &[u8]) -> Vec<u8> {
        let mut kept = Vec::with_capacity(buffer.len());
        for g in turbonop_pdb_write::gsi::records(buffer) {
            if self.wanted(g) {
                kept.extend_from_slice(g);
            }
        }
        kept
    }
}
/// The frame data records (32 bytes each) in order of their RVA, as link.exe
/// writes them, whatever order the modules gave them in.
fn sort_frames(new_fpo: &mut Vec<u8>) {
    let mut records: Vec<&[u8; 32]> = new_fpo.as_chunks::<32>().0.iter().collect();
    if records.is_sorted_by_key(|r| u32::from_le_bytes(r[0..4].try_into().expect("4"))) {
        return;
    }
    records.sort_by_key(|r| u32::from_le_bytes(r[0..4].try_into().expect("4")));
    *new_fpo = records.into_iter().flatten().copied().collect();
}

/// The string at `at` in an object's string table (empty, past its end).
fn string_at(strings: &[u8], at: u32) -> &[u8] {
    strings
        .get(at as usize..)
        .and_then(|rest| rest.split(|&b| b == 0).next())
        .unwrap_or_default()
}

/// A module's first contribution, as its entry among the modules gives it:
/// of `contribs`, the first of its code's, if it has any.
fn first_contribution(contribs: &[Contrib], module: usize) -> Contrib {
    contribs
        .iter()
        .find(|c| usize::from(c.module) == module && c.characteristics & scn::CNT_CODE != 0)
        .copied()
        .unwrap_or(Contrib::NONE)
}

/// Where a frame's program is in its record (`FRAMEDATA`): an offset in a
/// string table.
const FRAME_PROGRAM: std::ops::Range<usize> = 20..24;

/// A module's finishing steps (`b`, built: see [`module_built`]): a fresh
/// one's file statics' and checksums' names put in `/names` (`names`), and
/// its files (`files`); its frame data put in `new_fpo`; the symbol kinds it
/// kept as they were noted in `unknown`.
fn finish_module(
    b: &mut Built,
    names: &mut StringTable,
    files: &mut turbonop_pdb_write::dbi::ModuleFiles,
    new_fpo: &mut Vec<u8>,
    unknown: &mut Vec<u16>,
) {
    // (Each S_FILESTATIC's file name, from the object's string table to
    // the PDB's.)
    if !b.copied {
        let strings = &b.strings;
        b.stream
            .remap_file_statics(&mut |off| names.insert(string_at(strings, off)));
    }
    if !b.copied && !b.checksums.is_empty() {
        // Each entry: name offset (in the object's string table), size,
        // kind, the checksum, padded to 4.
        // (Changed where they are: wanted no more as they were.)
        let mut c = std::mem::take(&mut b.checksums);
        let name_at = |c: &[u8], at: usize| {
            let off = u32::from_le_bytes(c[at..at + 4].try_into().expect("4"));
            string_at(&b.strings, off)
        };
        // (The names counted first: the module's list made at its size.)
        let (mut count, mut bytes, mut at) = (0usize, 0usize, 0usize);
        while at + 6 <= c.len() {
            count += 1;
            bytes += name_at(&c, at).len();
            at = (at + 6 + usize::from(c[at + 4])).next_multiple_of(4);
        }
        files.reserve(count, bytes);
        let mut at = 0usize;
        while at + 6 <= c.len() {
            let len = usize::from(c[at + 4]);
            let name = name_at(&c, at);
            let new = names.insert(name);
            files.push(name);
            c[at..at + 4].copy_from_slice(&new.to_le_bytes());
            at = (at + 6 + len).next_multiple_of(4);
        }
        b.stream.add_subsection(sub::CHECKSUMS, &c);
    }
    // (Each frame's program, from the object's string table to the PDB's.)
    for frame in b.frames.as_chunks_mut::<32>().0 {
        let at = u32::from_le_bytes(frame[FRAME_PROGRAM].try_into().expect("4"));
        let program = string_at(&b.strings, at);
        frame[FRAME_PROGRAM].copy_from_slice(&names.insert(program).to_le_bytes());
    }
    new_fpo.extend_from_slice(&b.frames);
    for k in &b.stream.unknown_kinds {
        if !unknown.contains(k) {
            unknown.push(*k);
        }
    }
}

/// A module built afresh from its object's debug information (`d`): its
/// symbols' and subsections' type indices renumbered by `map` (ids'
/// function types by `func_type`), as module `m`; its typedefs among the
/// globals kept where `typedef_kept` says (filtered as they are added: no
/// copy of them all after).
fn module_built(
    d: &Patched<'_>,
    map: &IndexMap,
    func_type: &(dyn Fn(u32) -> u32 + Sync),
    m: u16,
    typedef_kept: &dyn Fn(&[u8]) -> bool,
) -> Built {
    // (Built in buffers of its own, their room made once from its
    // subsections' sizes: not built in a scratch stream and copied out,
    // 3.6 GB of copies on chrome.dll. Its modules are built by batches, so
    // only a batch's buffers are held at once.)
    module_built_in(ModuleStream::default(), d, map, func_type, m, typedef_kept)
}

/// [`module_built`], in `stream` (empty).
fn module_built_in(
    mut stream: ModuleStream,
    d: &Patched<'_>,
    map: &IndexMap,
    func_type: &(dyn Fn(u32) -> u32 + Sync),
    m: u16,
    typedef_kept: &dyn Fn(&[u8]) -> bool,
) -> Built {
    let mut strings = Vec::new();
    let mut checksums = Vec::new();
    let mut frames = Vec::new();
    let remap = |ti: u32, id: bool| map.map(ti, id);
    // (The stream's room made once: the records grow only by their padding,
    // and leave for the globals (on chrome.dll, 2.5 of 3.8 GB stay; the
    // globals kept, 0.7 GB, are under a quarter in most modules); the
    // subsections grow by their headers and padding.)
    // (And the symbols' room for the C13 subsections and the file
    // checksums' subsection, put after them when the stream is finished.)
    let (mut symbols, mut c13, mut checksums_len) = (0usize, 0usize, 0usize);
    for (kind, _, range) in &d.debug.subsections {
        match *kind {
            sub::SYMBOLS => symbols += range.len(),
            sub::LINES | sub::CROSS_IMPORTS | sub::CROSS_EXPORTS | sub::INLINEE_LINES => {
                c13 += range.len() + 12;
            }
            sub::CHECKSUMS if checksums_len == 0 => checksums_len = range.len(),
            _ => {}
        }
    }
    stream.reserve(symbols + symbols / 64 + c13 + checksums_len + 32, c13);
    stream.globals.reserve(symbols / 4);
    // (The sections whose symbols are cut off: nothing after those is taken.)
    let mut stopped: Vec<usize> = Vec::new();
    for (kind, s, range) in &d.debug.subsections {
        if stopped.contains(s) {
            continue;
        }
        let (kind, (section, patches)) = (*kind, d.section(*s));
        let data = &section[range.clone()];
        // (The subsection relocated: patched, as a copy, where any patch
        // falls in it.)
        let patched = || -> Cow<'_, [u8]> {
            if patches.any_in(range.clone()) {
                let mut v = data.to_vec();
                patches.apply(range.start, &mut v);
                Cow::Owned(v)
            } else {
                Cow::Borrowed(data)
            }
        };
        match kind {
            sub::SYMBOLS => {
                let whole = stream.add_symbols_patched(
                    data,
                    // (The records in order: their patches found in turn.)
                    &{
                        let next = std::cell::Cell::new(patches.first_after(range.start));
                        move |at, rec: &mut [u8]| {
                            patches.apply_in_order(&next, range.start + at, rec);
                        }
                    },
                    &remap,
                    &func_type,
                    m,
                    typedef_kept,
                );
                if !whole {
                    stopped.push(*s);
                }
            }
            sub::STRINGS if strings.is_empty() => strings = patched().into_owned(),
            sub::CHECKSUMS if checksums.is_empty() => checksums = patched().into_owned(),
            sub::LINES | sub::CROSS_IMPORTS | sub::CROSS_EXPORTS => {
                stream.add_subsection_patched(kind, data, &mut |copy| {
                    if patches.any_in(range.clone()) {
                        patches.apply(range.start, copy);
                    }
                });
            }
            sub::INLINEE_LINES => stream.add_subsection_patched(kind, data, &mut |v| {
                if patches.any_in(range.clone()) {
                    patches.apply(range.start, v);
                }
                if v.len() >= 4 {
                    let extra = u32::from_le_bytes(v[0..4].try_into().expect("4")) == 1;
                    let mut at = 4usize;
                    while at + 12 <= v.len() {
                        let ti = u32::from_le_bytes(v[at..at + 4].try_into().expect("4"));
                        v[at..at + 4].copy_from_slice(&map.map(ti, true).to_le_bytes());
                        at += 12;
                        if extra && at + 4 <= v.len() {
                            let k =
                                u32::from_le_bytes(v[at..at + 4].try_into().expect("4")) as usize;
                            at += 4 + 4 * k;
                        }
                    }
                }
            }),
            // Each subsection: a relocated base (its function's address),
            // then FRAMEDATA records (32 bytes) whose start is relative to
            // it; the records, at their addresses.
            sub::FRAMEDATA if data.len() >= 4 => {
                let data = patched();
                let base = u32::from_le_bytes(data[0..4].try_into().expect("4"));
                for rec in data[4..].as_chunks::<32>().0 {
                    let start = u32::from_le_bytes(rec[0..4].try_into().expect("4"));
                    frames.extend_from_slice(&start.wrapping_add(base).to_le_bytes());
                    frames.extend_from_slice(&rec[4..]);
                }
            }
            _ => {}
        }
    }
    stopped.extend(
        d.debug
            .cut_off
            .iter()
            .filter(|s| !stopped.contains(s))
            .copied()
            .collect::<Vec<_>>(),
    );
    // (With room for the file checksums' subsection still to come.)
    Built {
        stream: stream.sized(checksums.len() + 16),
        strings,
        checksums,
        frames,
        cut_off: stopped.len(),
        copied: false,
        old: None,
        kept_globals: None,
        in_gsi: false,
    }
}

/// What one object gives the PDB, read in parallel: its subsections, and
/// the patches that relocate them.
#[derive(Default)]
struct ObjectDebug {
    /// The sections: each its bytes, its patches' run of `patches`, and
    /// (if its patches are made later) its object and its index there.
    #[allow(clippy::type_complexity)]
    sections: Vec<(Cow<'static, [u8]>, std::ops::Range<u32>, Option<(u32, u32)>)>,
    /// The patches that relocate the sections, one run for each.
    patches: Vec<Patch>,
    /// Each subsection: its kind, its section, where it is in that.
    subsections: Vec<(u32, usize, std::ops::Range<usize>)>,
    /// FPO records (`FPO_DATA`, 16 bytes each) from `.debug$F`, relocated.
    fpo: Vec<u8>,
    /// The sections whose subsections end before they do
    /// ([`Subsections::cut_off`]).
    cut_off: Vec<usize>,
}

/// An object's debug information with its sections' patches
/// ([`ObjectDebug::patched`]): each section's run of `patches`.
struct Patched<'a> {
    debug: &'a ObjectDebug,
    patches: &'a [Patch],
    runs: &'a [std::ops::Range<u32>],
}

impl Patched<'_> {
    /// Section `s`: its bytes, and the patches that relocate them.
    fn section(&self, s: usize) -> (&[u8], PatchList<'_>) {
        let run = &self.runs[s];
        (
            &self.debug.sections[s].0,
            PatchList(&self.patches[run.start as usize..run.end as usize]),
        )
    }
}

thread_local! {
    /// Each thread's lists for [`ObjectDebug::patched`]: their room kept
    /// from module to module, and given back once all are built
    /// ([`patches_given_back`]).
    static PATCHES: std::cell::RefCell<(Vec<Patch>, Vec<std::ops::Range<u32>>)> =
        const { std::cell::RefCell::new((Vec::new(), Vec::new())) };
}

/// Every thread's [`PATCHES`]' room given back: the modules are built.
fn patches_given_back() {
    turbonop_par::on_every_thread(|| PATCHES.set((Vec::new(), Vec::new())));
}

impl ObjectDebug {
    /// It with its sections' patches (`patches_into(f, s, list)`: the
    /// patches of object `f`'s section `s`, added to `list`), where
    /// [`object_debug`] left them for later: made into `list` (with each
    /// section's run of it in `runs`), lists a thread keeps from module to
    /// module (not a list made, grown and given back for each: 1.3 GB of
    /// chrome.dll's allocations).
    fn patched<'a>(
        &'a self,
        patches_into: &dyn Fn(u32, u32, &mut Vec<Patch>),
        list: &'a mut Vec<Patch>,
        runs: &'a mut Vec<std::ops::Range<u32>>,
    ) -> Patched<'a> {
        list.clear();
        runs.clear();
        if self.sections.iter().all(|x| x.2.is_none()) {
            runs.extend(self.sections.iter().map(|x| x.1.clone()));
            return Patched {
                debug: self,
                patches: &self.patches,
                runs,
            };
        }
        list.extend_from_slice(&self.patches);
        for (_, run, origin) in &self.sections {
            runs.push(match *origin {
                Some((f, s)) => {
                    let first = crate::n32(list.len());
                    patches_into(f, s, list);
                    first..crate::n32(list.len())
                }
                None => run.clone(),
            });
        }
        Patched {
            debug: self,
            patches: list,
            runs,
        }
    }

    /// The subsections, in order: (kind, data), not relocated (their
    /// type indices as they were).
    fn subs(&self) -> impl Iterator<Item = (u32, &[u8])> {
        self.subsections
            .iter()
            .map(|(kind, s, r)| (*kind, &self.sections[*s].0[r.clone()]))
    }
}

/// The linker's `S_COMPILE3`, for the CodeView CPU `cpu` (CV_CFL_*).
fn compile3(link: &mut ModuleStream, cpu: u16) {
    let mut c = Vec::new();
    c.extend_from_slice(&7u32.to_le_bytes()); // language: link
    c.extend_from_slice(&cpu.to_le_bytes());
    for v in [0u16, 0, 0, 0, 14, 52, 0, 0] {
        c.extend_from_slice(&v.to_le_bytes());
    }
    c.extend_from_slice(b"turbonop-link\0");
    link.add_record(0x113C, &c); // S_COMPILE3
}

/// `S_OBJNAME`: an object's name, no signature.
fn objname(link: &mut ModuleStream, name: &[u8]) {
    let mut b = 0u32.to_le_bytes().to_vec();
    b.extend_from_slice(name);
    b.push(0);
    link.add_record(0x1101, &b); // S_OBJNAME
}

/// The module of the export object (the `.exp`), which link.exe links into
/// the image as an object: what the object's own debug information says.
/// (With `/NOEXP` too, where link.exe's is named for a temporary file.)
fn export_object_module(
    r: &Resolved,
    l: &Layout,
    names: &mut StringTable,
) -> (ModuleInfo, Option<ModuleStreamDone>) {
    let path = crate::link::output_path(&r.config).unwrap_or_default();
    let name = full_path(
        &crate::link::export_object_path(&r.config, &path)
            .display()
            .to_string(),
    )
    .into_bytes();
    let mut info = ModuleInfo {
        name: name.clone(),
        obj: name,
        first: Contrib::NONE,
        ..ModuleInfo::default()
    };
    let mut stream = ModuleStream::default();
    if let Some(t) = &l.exports {
        let debug = crate::link::with_export_object(&r.config, t, &path, |x| {
            crate::exp::debug_information(&t.directory, x)
        });
        for (kind, body) in &debug.symbols {
            stream.add_record(*kind, body);
        }
        if let Some((def, hash)) = &debug.def {
            let at = names.insert(def.as_bytes());
            info.files.push(def.as_bytes());
            stream.add_subsection(sub::CHECKSUMS, &crate::exp::checksum(at, hash));
        }
    }
    info.sym_bytes = stream.sym_bytes();
    info.c13_bytes = stream.c13_bytes();
    (info, Some(ModuleStreamDone::Bytes(stream.finish())))
}

/// An `S_ENVBLOCK`'s strings: each name and its value, then the options
/// the linker was given (`cmd`), unless they make the record too long.
fn environment_block(strings: &[(&str, &str)], options: &str) -> Vec<u8> {
    /// The longest record's contents.
    const MOST: usize = 0xFFFC;
    let mut block = vec![0u8];
    let add = |block: &mut Vec<u8>, name: &str, value: &str| {
        for text in [name, value] {
            block.extend_from_slice(text.as_bytes());
            block.push(0);
        }
    };
    for (name, value) in strings {
        add(&mut block, name, value);
    }
    let without = block.len();
    if !options.is_empty() {
        add(&mut block, "cmd", options);
        if block.len() + 1 > MOST {
            block.truncate(without);
        }
    }
    block.push(0);
    block
}

/// The options among the command line's `words`, as link.exe has them in
/// the PDB: each after a space, in quotes if it has a space; no inputs.
/// (`/TURBONOP:` ones, which say how to link and not what, left out.)
fn options_given(words: &[String]) -> String {
    let mut out = String::new();
    for word in words {
        match crate::args::Arg::parse(word) {
            crate::args::Arg::Option { name, .. } if name != "turbonop" => {}
            _ => continue,
        }
        let quote = if word.contains(' ') { "\"" } else { "" };
        out.extend([" ", quote, word.as_str(), quote]);
    }
    out
}

/// The CodeView CPU (CV_CFL_*) for a COFF machine.
fn codeview_cpu(machine: u16) -> u16 {
    match machine {
        0x14C => 0x03,
        0x1C4 => 0xF4,
        0x8664 => 0xD0,
        _ => 0xF6,
    }
}

/// An imported function's name in its thunk's record, as link.exe gives it:
/// of `symbol`'s decorated name, the name alone (`N::f` for a C++ name, `f`
/// for x86's `_f@4`).
fn thunk_name(symbol: &[u8], x86: bool) -> Cow<'_, [u8]> {
    if symbol.starts_with(b"?")
        && let Ok(text) = std::str::from_utf8(symbol)
        && let Some(name) = turbonop_demangle::Demangler::new()
            .demangle(text, turbonop_demangle::msvc::flags::NAME_ONLY)
    {
        return Cow::Owned(name.into_bytes());
    }
    Cow::Borrowed(crate::resolve::undecorated(symbol, x86))
}

/// An import's records in its `Import:` module: the DLL's name as an
/// object's, and the compiler's; its thunk's follow, if it has one.
fn import_symbols(s: &mut ModuleStream, cpu: u16, dll: &[u8]) {
    objname(s, dll);
    compile3(s, cpu);
}

/// A thunk of an import's in its `Import:` module (`module`), after
/// [`import_symbols`]: `S_THUNK32` (at `(segment, offset)`, `size` bytes,
/// named `name`) and its end.
fn thunk_symbols(
    s: &mut ModuleStream,
    (segment, offset): (u16, u32),
    size: u16,
    name: &[u8],
    module: u16,
) {
    let mut b = Vec::new();
    for _ in 0..3 {
        b.extend_from_slice(&0u32.to_le_bytes()); // parent, end, next
    }
    b.extend_from_slice(&offset.to_le_bytes());
    b.extend_from_slice(&segment.to_le_bytes());
    b.extend_from_slice(&size.to_le_bytes());
    b.push(0); // ordinal: none
    b.extend_from_slice(name);
    b.push(0);
    s.add_symbols(&record(0x1102, &b), &|t, _| t, &|t| t, module);
    s.add_symbols(&record(0x0006, &[]), &|t, _| t, &|t| t, module);
}

/// A whole symbol record of `kind` and `body` (as a subsection holds it),
/// its name cut if it's too long for one.
fn record(kind: u16, body: &[u8]) -> Vec<u8> {
    let body = turbonop_pdb_write::module::fitting(body);
    let mut v = Vec::with_capacity(4 + body.len());
    v.extend_from_slice(&crate::n16(2 + body.len()).to_le_bytes());
    v.extend_from_slice(&kind.to_le_bytes());
    v.extend_from_slice(&body);
    v
}

/// The `S_SECTION` record of `* Linker *` for output section `n`.
fn section_record(n: u16, sec: &crate::layout::OutputSection) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&n.to_le_bytes());
    b.push(12); // alignment: 4 KB, as a power of two
    b.push(0);
    b.extend_from_slice(&sec.rva.to_le_bytes());
    b.extend_from_slice(&sec.virtual_size.to_le_bytes());
    b.extend_from_slice(&sec.characteristics.to_le_bytes());
    b.extend_from_slice(&sec.name);
    b.push(0);
    b
}

/// The PDB's types, as far as they can go before the image is laid out:
/// the type sources found and read, and their records numbered (see
/// [`merge::prepare`]). A link does this while it lays out the image.
pub struct TypeWork {
    types: Vec<Types>,
    prepared: merge::Prepared<'static, 'static>,
    warnings: Vec<Diagnostic>,
    /// The last link's PDB (the incremental layout's), if this link updates
    /// it in place (its types a known source).
    last: Option<turbonop_mmap::Mmap>,
    /// By file: whether its module stream is copied from the last PDB.
    copied: Vec<bool>,
    /// The type servers to keep (a patch's: see
    /// [`crate::incremental::ServerHashes`]): each one's place among the
    /// sources (for its map), path, and hashes.
    servers: Vec<(usize, String, crate::incremental::ServerHashes)>,
    /// The objects that use a precompiled header: each one's place among
    /// the sources (for its map), the header's key, and how many of its
    /// first records are the header's; and the headers' records' indices
    /// they were given, fixed (see [`crate::incremental::save_pch_indices`]).
    pch_users: Vec<(usize, crate::incremental::Id, usize)>,
    pch_fixed: turbonop_hash::Map<crate::incremental::Id, Vec<u32>>,
    /// The `/NATVIS` and `/SOURCELINK` files, set by the caller (read
    /// first, so that one that can't be read stops the link).
    pub sources: Vec<crate::pdb_sources::SourceFile>,
}

/// The PDB's types for the link `r`, before its layout ([`TypeWork`]).
/// In the incremental layout, the last link's PDB (if there is
/// one: `last_pdb`) is the first source: each record it has keeps its
/// index, and what is new is numbered after it (the type and id streams
/// append-only).
///
/// The objects `unchanged` names (by file) have the same module as the last
/// link's: their records are its PDB's already, and their module streams
/// are copied from it ([`build`]), so they take no part in the merge (but
/// those [`copyable`] leaves out).
pub fn types(
    r: &Resolved,
    last_pdb: Option<&Path>,
    unchanged: &[bool],
    ilk: Option<&Arc<Ilk>>,
) -> TypeWork {
    let all = Units::of(r).list;
    let pdb = pdb_path(r, &crate::link::output_path(&r.config).unwrap_or_default());
    let mut work = types_of(
        &all,
        r.config.time_detail,
        last_pdb,
        &|last| copyable(r, unchanged, last),
        false,
        r.config.turbonop.incremental,
        ilk,
        &r.header_hashes,
        &crate::repro::ServerLookup {
            maps: &r.config.pdb_maps,
            reads: r.config.reads.as_ref(),
            pdb: Some(&pdb),
        },
    );
    // (What the merge's pruning needs of the records alone, found while
    // the image is laid out: an incremental link keeps every record.)
    if !r.config.turbonop.incremental {
        let started = std::time::Instant::now();
        work.prepared.find_definitions();
        if r.config.time_detail {
            eprintln!(
                "pdb: definitions found: {:.1} ms",
                started.elapsed().as_secs_f64() * 1000.0
            );
        }
    }
    work
}

/// A precompiled header's records' hashes and flags, and whether they were
/// made in this link (else kept from the last).
type HeaderHashes = (Vec<(u128, u8)>, bool);

/// [`types`], of the objects `all` (a link's, or a patch's changed objects
/// and their precompiled headers' objects); `timing`: `/TIME+`; type
/// servers looked for as `lookup` says; `copied`: the files whose records are
/// the last PDB's (given its bytes) already; `hashes_kept`: whether the merge's
/// records' hashes are wanted (an incremental link's, for the next).
#[allow(clippy::too_many_arguments)]
pub fn types_of(
    all: &[Unit<'_>],
    timing: bool,
    last_pdb: Option<&Path>,
    copied: &dyn Fn(&[u8]) -> Vec<bool>,
    servers_kept: bool,
    hashes_kept: bool,
    ilk: Option<&Arc<Ilk>>,
    ahead: &crate::warm::HeaderHashes,
    lookup: &crate::repro::ServerLookup<'_>,
) -> TypeWork {
    let mut warnings = Vec::new();
    let n = all.len();
    let files: Vec<usize> = (0..n).collect();
    let mut last = std::time::Instant::now();
    let mut lap = |what: &str| {
        if timing {
            eprintln!(
                "pdb: {what}: {:.1} ms",
                last.elapsed().as_secs_f64() * 1000.0
            );
        }
        last = std::time::Instant::now();
    };
    // 2. The type sources: objects' records (a /Yu object's after its
    // precompiled header's), and type servers, each read once.
    let mut sources: Vec<SourceOrPrehashed<'static>> = Vec::new();
    let mut last: Option<turbonop_mmap::Mmap> = None;
    // (Its key, if it's a known source.)
    let mut last_key: Option<crate::incremental::PdbKey> = None;
    // (Mapped, and given up before this link updates it in place. Its
    // records' hashes as the last link's merge kept them, if they are this
    // PDB's: a known source, its records neither read nor written again.
    // Else no last PDB: this link writes one afresh.)
    if let Some(path) = last_pdb
        && let Ok(map) = turbonop_mmap::Mmap::open(path)
    {
        let key = turbonop_pdb::Pdb::parse(&map)
            .map(|p| crate::incremental::PdbKey {
                guid: p.info().guid(),
                age: p.info().age(),
            })
            .ok();
        // (Its modules' globals must be its too: copied modules take theirs.)
        let table = key
            .filter(|&k| {
                ilk.is_some_and(|i| crate::incremental::globals_are(&i.side(kind::GLOBALS), k))
            })
            .and_then(|k| crate::incremental::KnownTable::open(&ilk?.side(kind::HASHES), k));
        if let Some(t) = table {
            last_key = key;
            let [types, ids] = t.counts();
            sources.push(SourceOrPrehashed::Prehashed(std::sync::Arc::new(
                merge::Prehashed::known(types, ids, Box::new(t)),
            )));
            last = Some(map);
        }
        lap("the last link's types");
    }
    // (Without it, nothing to copy from: each object takes part, the PDB
    // written afresh.)
    let copied = last.as_deref().map(copied).unwrap_or_default();
    let mut types: Vec<Types> = Vec::with_capacity(n);
    // Each object's .debug$T and .debug$P records, found on every core.
    // (An object's types packed, where each starts; a precompiled header's,
    // few, as slices.)
    let records: Vec<(merge::ObjectRecords<'static>, Header)> =
        turbonop_par::map_balanced(&files, 1, |&f| {
            let FileKind::Object { object, .. } = &all[f].file.kind else {
                return Default::default();
            };
            let find = |name: &[u8]| all[f].section_named(object, name);
            let header: Header = find(b".debug$P")
                .map(|s| type_records(s.data(object)))
                .filter(|h| !h.is_empty())
                .map(|h| {
                    let sig = header_signature(&h);
                    (h.into(), sig)
                });
            // (A copied module's object takes no part: its types aren't
            // read, but its precompiled header's, which others may need.)
            if copied.get(all[f].index).copied().unwrap_or(false) {
                return (merge::ObjectRecords::default(), header);
            }
            // (With clang's hashes of them, if it has them: not hashed
            // again.)
            let types = find(b".debug$T")
                .map(|s| {
                    let records = merge::ObjectRecords::of_section(s.data(object));
                    match find(b".debug$H") {
                        Some(h) => records.with_global_hashes(h.data(object)),
                        None => records,
                    }
                })
                .unwrap_or_default();
            (types, header)
        });
    lap("type sources: records found");
    // (The merge's hash: clang's, for a link whose objects' records mostly
    // came with theirs (`.debug$H`), and that keeps nothing for a next
    // link (whose kept hashes are ours); else ours, faster to make.)
    let hashing = if ilk.is_none() && last_pdb.is_none() {
        let (with, without) = records.iter().fold((0usize, 0usize), |(w, wo), (t, _)| {
            if t.has_global_hashes() {
                (w + t.len(), wo)
            } else {
                (w, wo + t.len())
            }
        });
        merge::TypeHash::for_records(with, without)
    } else {
        merge::TypeHash::Folded
    };
    // Precompiled headers: their .debug$P records. (From here on a header's
    // signature is its key: see [`Headers`].)
    let headers = Headers::of(
        files
            .iter()
            .zip(&records)
            .filter_map(|(&f, (_, p))| match (p, &all[f].file.kind) {
                (Some((recs, Some(sig))), FileKind::Object { object, .. }) => {
                    Some((*sig, compiled_as(object).unwrap_or_default(), recs.clone()))
                }
                _ => None,
            })
            .collect(),
    );
    let pch = &headers.records;
    // Each precompiled header's records hashed once, on every core: its
    // users' sources take their hashes rather than hash them again.
    // (In the incremental layout, kept beside the PDB from one link to the
    // next, by their records' hash.)
    let sigs: Vec<u32> = pch.keys().copied().collect();
    let cache_side = last_pdb.and(ilk).map(|i| i.side(kind::PCH));
    let cached = cache_side
        .as_ref()
        .map(crate::incremental::load_pch_hashes)
        .unwrap_or_default();
    // (Their records' hashes, by which the incremental layout keeps them:
    // tens of megabytes each, hashed on every core. Without an `.ilk`,
    // which nothing then reads, their signatures.)
    let keys: Vec<crate::incremental::Id> = if ilk.is_some() {
        sigs.iter()
            .map(|sig| crate::incremental::stable_id_parallel(&pch[sig]))
            .collect()
    } else {
        sigs.iter()
            .map(|&sig| crate::incremental::Id::from(sig))
            .collect()
    };
    let made: Vec<Option<HeaderHashes>> =
        turbonop_par::map_balanced(&(0..sigs.len()).collect::<Vec<_>>(), 1, |&i| {
            // (Kept from the last link; else hashed while symbols were
            // resolved; else now.)
            if let Some(h) = cached.get(&keys[i]) {
                return Some((h.clone(), false));
            }
            // (Those hashed early are ours: taken, not copied.)
            let early = ahead
                .lock()
                .ok()
                .filter(|_| hashing == merge::TypeHash::Folded && headers.is_alone(sigs[i]))
                .and_then(|mut m| m.remove(&sigs[i]));
            match early {
                Some(h) => Some((h, true)),
                None => merge::hash_records(&pch[&sigs[i]], hashing)
                    .ok()
                    .map(|h| (h, true)),
            }
        });
    if let Some(side) = &cache_side
        && made.iter().flatten().any(|m| m.1)
    {
        let entries: Vec<(crate::incremental::Id, &[(u128, u8)])> = keys
            .iter()
            .zip(&made)
            .filter_map(|(&k, m)| m.as_ref().map(|m| (k, m.0.as_slice())))
            .collect();
        if let Err(e) = crate::incremental::save_pch_hashes(side, &entries) {
            warnings.push(Diagnostic::warning(
                Code::PDB_NOT_FOUND,
                format!("the precompiled headers' hashes: {e}"),
            ));
        }
    }
    let pch_hashes: turbonop_hash::Map<u32, Vec<(u128, u8)>> = made
        .into_iter()
        .zip(&sigs)
        .filter_map(|(h, &sig)| h.map(|h| (sig, h.0)))
        .collect();
    lap("type sources: precompiled headers");
    // (The sources to hash on from their headers': each one's place among
    // the sources, its header's signature, how many of its records.)
    let mut with_prefix: Vec<(usize, u32, usize)> = Vec::new();
    // (Each precompiled header's records' indices as the last link gave
    // them, in the PDB this link updates in place: not looked up again.)
    let key_of_sig: turbonop_hash::Map<u32, crate::incremental::Id> =
        sigs.iter().copied().zip(keys.iter().copied()).collect();
    let pch_fixed = match (ilk, last_key) {
        (Some(i), Some(k)) => {
            crate::incremental::load_pch_indices(&i.side(kind::PCH_INDICES), k.guid)
        }
        _ => turbonop_hash::Map::default(),
    };
    let fixed_for = |sig: u32, count: usize| -> Option<Vec<u32>> {
        let v = pch_fixed.get(key_of_sig.get(&sig)?)?;
        (v.len() >= count).then(|| v[..count].to_vec())
    };
    // (Else each header's records once, a source of their own right before
    // their first user's: its users' first records theirs, not binned
    // again. By signature: the source, how many records.)
    let mut shared_of: turbonop_hash::Map<u32, (usize, usize)> = turbonop_hash::Map::default();
    // The type server an LF_TYPESERVER2 record names.
    let server_of =
        |t: &merge::ObjectRecords<'static>| -> Option<turbonop_codeview::types::TypeServer<'static>> {
            let rec = t.get(0)?;
            turbonop_codeview::TypeRecord {
                kind: kind_of(rec),
                data: rec.get(4..).unwrap_or_default(),
            }
            .type_server()
        };
    // Each type server, read once (the first object naming it says where
    // to look), all of them at once. (Known by its GUID and its name: the
    // Visual C++ libraries' have all the same GUID, all ones.)
    type ServerKey = ([u8; 16], Vec<u8>);
    let key_of = |server: &turbonop_codeview::types::TypeServer<'_>| -> ServerKey {
        (server.guid, server.name.to_ascii_lowercase())
    };
    let mut first_named: Vec<(turbonop_codeview::types::TypeServer<'static>, usize)> = Vec::new();
    {
        let mut named: turbonop_hash::Set<ServerKey> = turbonop_hash::Set::default();
        for (f, (t, _)) in records.iter().enumerate() {
            if let Some(server) = server_of(t)
                && named.insert(key_of(&server))
            {
                first_named.push((server, f));
            }
        }
    }
    // (A patch's type servers hashed on from what the last patch kept of
    // them, if they begin as they did then: `<pdb>.tsh`.)
    let kept_path = last_pdb
        .filter(|_| servers_kept)
        .and(ilk)
        .map(|i| i.side(kind::SERVERS));
    let kept_servers = kept_path
        .as_ref()
        .map(crate::incremental::load_server_hashes)
        .unwrap_or_default();
    // (Given up as read: written again, of the PDB written, once it is. Its
    // indices are the last PDB's only if it was written for it.)
    if let Some(p) = &kept_path {
        p.remove();
    }
    let indices_kept = last_key.is_some() && kept_servers.key == last_key;
    lap("type sources: servers' hashes read");
    let unusable = UnusableServers::default();
    #[allow(clippy::type_complexity)]
    let read_all: Vec<(
        Result<(PathBuf, u32, SourceOrPrehashed<'static>), Diagnostic>,
        Option<(String, crate::incremental::ServerHashes)>,
    )> = turbonop_par::map_balanced(&first_named, 1, |(server, f)| {
        let unit = &all[*f];
        let read_now = || read_server(server, unit.name(), unit.is_member(), lookup, &unusable);
        if kept_path.is_none() {
            let read = read_now().map(|s| (s.path, s.age, SourceOrPrehashed::Source(s.source)));
            return (read, None);
        }
        let t0 = std::time::Instant::now();
        let say = |what: &str, t: std::time::Instant| {
            if timing {
                eprintln!(
                    "  server: {what}: {:.1} ms",
                    t.elapsed().as_secs_f64() * 1000.0
                );
            }
        };
        match read_now() {
            Err(e) => (Err(e), None),
            Ok(Server {
                path,
                age,
                source: src,
            }) => {
                say("read", t0);
                let t0 = std::time::Instant::now();
                let key = path.to_string_lossy().into_owned();
                let (kept, now) = server_hashes_now(&src, kept_servers.servers.get(&key));
                say("chunks", t0);
                let empty = [Vec::new(), Vec::new()];
                let prefix = kept.map_or(&empty, |k| &k.hashes);
                let fixed = kept
                    .filter(|_| indices_kept)
                    .map_or([Vec::new(), Vec::new()], |k| k.indices.clone());
                match merge::Prehashed::pdb_with_prefix(src, &prefix[0], &prefix[1], fixed, hashing)
                {
                    Some((p, Ok(all_hashes))) => (
                        Ok((
                            path,
                            age,
                            SourceOrPrehashed::Prehashed(std::sync::Arc::new(p)),
                        )),
                        Some((key, now.with_hashes(all_hashes))),
                    ),
                    Some((p, Err(_))) => (
                        Ok((
                            path,
                            age,
                            SourceOrPrehashed::Prehashed(std::sync::Arc::new(p)),
                        )),
                        None,
                    ),
                    None => {
                        let why = format!("can't read the PDB '{key}'");
                        (
                            Err(no_debug_info(Code::CANNOT_READ_PDB, &why, unit.name())),
                            None,
                        )
                    }
                }
            }
        }
    });
    lap("type sources: servers read");
    let mut pending: turbonop_hash::Map<ServerKey, (String, crate::incremental::ServerHashes)> =
        turbonop_hash::Map::default();
    #[allow(clippy::type_complexity)]
    let mut read: turbonop_hash::Map<
        ServerKey,
        Result<(PathBuf, u32, SourceOrPrehashed<'static>), Diagnostic>,
    > = turbonop_hash::Map::default();
    for ((src, kept), (server, _)) in read_all.into_iter().zip(&first_named) {
        if let Some(k) = kept {
            pending.insert(key_of(server), k);
        }
        read.insert(key_of(server), src);
    }
    // Each type server read: its place among the sources, its path, its age.
    let mut servers: turbonop_hash::Map<ServerKey, (usize, PathBuf, u32)> =
        turbonop_hash::Map::default();
    // (Each server kept, with its place among the sources, for its map.)
    let mut servers_now: Vec<(usize, String, crate::incremental::ServerHashes)> = Vec::new();
    for (unit, (t, p)) in all.iter().zip(records) {
        let FileKind::Object { .. } = &unit.file.kind else {
            types.push(Types::None);
            continue;
        };
        if copied.get(unit.index).copied().unwrap_or(false) {
            types.push(Types::None);
            continue;
        }
        match t.get(0).map(kind_of) {
            Some(leaf::LF_TYPESERVER2) => {
                let server = server_of(&t).unwrap_or(turbonop_codeview::types::TypeServer {
                    guid: [0; 16],
                    age: 0,
                    name: b"",
                });
                let key = key_of(&server);
                let known = servers.entry(key.clone());
                if let std::collections::hash_map::Entry::Vacant(entry) = known {
                    // (Read again, from this object's directory, when the
                    // first object naming it couldn't find it.)
                    let found = read.remove(&key).unwrap_or_else(|| {
                        read_server(&server, unit.name(), unit.is_member(), lookup, &unusable)
                            .map(|s| (s.path, s.age, SourceOrPrehashed::Source(s.source)))
                    });
                    match found {
                        Ok((path, age, src)) => {
                            // (Noted for a repro case: in the order of the
                            // objects that name them.)
                            if let Some(reads) = lookup.reads {
                                reads.note(crate::repro::Read::TypeServer { path: path.clone() });
                            }
                            sources.push(src);
                            let place = sources.len() - 1;
                            if let Some((path, sh)) = pending.remove(&key) {
                                servers_now.push((place, path, sh));
                            }
                            entry.insert((place, path, age));
                        }
                        Err(e) => {
                            warnings.push(e);
                            types.push(Types::Lost);
                            continue;
                        }
                    }
                }
                let (place, path, age) = &servers[&key];
                // (The object's types added to it after it was saved.)
                if server.age > *age {
                    let why = format!(
                        "'{}' has other types than the object that uses it",
                        full_path(&path.to_string_lossy())
                    );
                    warnings.push(no_debug_info(Code::PDB_WITH_OTHER_TYPES, &why, unit.name()));
                    types.push(Types::Lost);
                } else {
                    types.push(Types::Server(*place));
                }
            }
            // LF_PRECOMP: start, count, signature, name: the header's
            // records first.
            Some(leaf::LF_PRECOMP) => {
                let rec = t.get(0).expect("an LF_PRECOMP");
                let count = rec
                    .get(8..12)
                    .map_or(0, |b| u32::from_le_bytes(b.try_into().expect("4")));
                let sig = rec
                    .get(12..16)
                    .map_or(0, |b| u32::from_le_bytes(b.try_into().expect("4")));
                let name = rec.get(16..).unwrap_or_default();
                let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())];
                // (One with fewer records than the object counts isn't the
                // one it was compiled with.)
                match headers
                    .find(sig, name)
                    .map(|key| (key, &pch[&key]))
                    .filter(|(_, h)| count as usize <= h.len())
                {
                    Some((sig, h)) => {
                        // (Its own records only, for one whose header is
                        // hashed, as they are (packed, not listed again):
                        // the header's put first on every core, below, not
                        // here one object at a time.)
                        let hashed = pch_hashes.contains_key(&sig);
                        let recs: merge::ObjectRecords<'static> = if hashed {
                            t.skip_first()
                        } else {
                            let mut recs: Vec<&'static [u8]> =
                                h.iter().take(count as usize).copied().collect();
                            recs.extend(t.iter().skip(1));
                            recs.into()
                        };
                        if hashed {
                            let count = count as usize;
                            if fixed_for(sig, count).is_none() && !shared_of.contains_key(&sig) {
                                // (Its records listed as it's hashed, on
                                // every core, below.)
                                shared_of.insert(sig, (sources.len(), count));
                                sources.push(SourceOrPrehashed::Source(Source::Object(
                                    merge::ObjectRecords::default(),
                                )));
                            }
                            with_prefix.push((sources.len(), sig, count));
                        }
                        sources.push(SourceOrPrehashed::Source(Source::Object(recs)));
                        types.push(Types::Source(sources.len() - 1));
                    }
                    None => {
                        let why = format!(
                            "its precompiled header's types can't be found: '{}' isn't in the link, or has changed",
                            String::from_utf8_lossy(name)
                        );
                        warnings.push(no_debug_info(
                            Code::PRECOMPILED_TYPES_NOT_FOUND,
                            &why,
                            unit.name(),
                        ));
                        types.push(Types::Lost);
                    }
                }
            }
            _ if p.is_some() || !t.is_empty() => {
                // (Its own records as they are, packed, without a header's.)
                let recs = match p {
                    None => t,
                    Some((h, _)) => {
                        let mut recs = Vec::with_capacity(h.len() + t.len());
                        recs.extend_from_slice(&h);
                        recs.extend(t.iter());
                        recs.into()
                    }
                };
                sources.push(SourceOrPrehashed::Source(Source::Object(recs)));
                types.push(Types::Source(sources.len() - 1));
            }
            _ if unknown_types(unit) => {
                warnings.push(damaged_debug_info(unit.name()));
                types.push(Types::Lost);
            }
            _ => types.push(Types::None),
        }
    }
    // (Hashed on from their headers', on every core.)
    let pch_users: Vec<(usize, crate::incremental::Id, usize)> = with_prefix
        .iter()
        .filter_map(|&(i, sig, count)| Some((i, *key_of_sig.get(&sig)?, count)))
        .collect();
    // (The headers' own sources too: all their records hashed already.)
    let mut prehash: Vec<(usize, u32, usize)> = with_prefix.clone();
    prehash.extend(shared_of.iter().map(|(&sig, &(i, n))| (i, sig, n)));
    // (Each one's records moved out, to be hashed: not copied.)
    #[allow(clippy::type_complexity)]
    let work: Vec<(
        usize,
        u32,
        usize,
        std::sync::Mutex<merge::ObjectRecords<'static>>,
    )> = prehash
        .into_iter()
        .filter(|&(_, sig, _)| pch_hashes.contains_key(&sig))
        .filter_map(|(i, sig, count)| match &mut sources[i] {
            SourceOrPrehashed::Source(Source::Object(recs)) => {
                Some((i, sig, count, std::sync::Mutex::new(std::mem::take(recs))))
            }
            _ => None,
        })
        .collect();
    // (Each header's records, one list for all its users.)
    let pch_heads: turbonop_hash::Map<u32, std::sync::Arc<[&'static [u8]]>> = shared_of
        .iter()
        .filter_map(|(&sig, &(_, n))| {
            let h = pch.get(&sig)?;
            // (The header's own list, where all of it is wanted.)
            Some((
                sig,
                if n >= h.len() {
                    h.clone()
                } else {
                    std::sync::Arc::from(&h[..n])
                },
            ))
        })
        .collect();
    // (The objects with the most records first, each to the first thread
    // free: a few large ones, met last, left most threads idle.)
    let made = turbonop_par::map_costed(
        work.len(),
        // (A header's own source: its records listed as it's hashed.)
        |k| {
            let (i, sig, count, recs) = &work[k];
            let own = recs.lock().map_or(0, |r| r.len());
            let head = shared_of
                .get(sig)
                .filter(|&&(f, _)| f == *i)
                .map_or(0, |_| *count);
            (own + head) as u64
        },
        |k| -> Option<merge::Prehashed<'static>> {
            let (i, sig, count, recs) = &work[k];
            let (i, sig, count) = (*i, *sig, *count);
            let own = recs
                .lock()
                .map(|mut r| std::mem::take(&mut *r))
                .unwrap_or_default();
            let all = pch_hashes.get(&sig)?;
            let prefix = &all[..count.min(all.len())];
            // (The header's own source: its records alone.)
            if shared_of.get(&sig).is_some_and(|&(f, _)| f == i) {
                let head = pch_heads.get(&sig).map_or(&[][..], |h| &h[..]);
                return Some(merge::Prehashed::with_prefix(
                    head.to_vec(),
                    prefix,
                    Vec::new(),
                    hashing,
                ));
            }
            // (A user of a header merged once: the header's records not
            // copied, one list for all its users.)
            if fixed_for(sig, count).is_none()
                && let Some(&(from, n)) = shared_of.get(&sig)
                && n == count
                && let Some(head) = pch_heads.get(&sig)
            {
                return Some(merge::Prehashed::with_shared_prefix(
                    head.clone(),
                    own,
                    prefix,
                    from,
                    hashing,
                ));
            }
            // (Else its header's records, then its own.)
            let head = pch.get(&sig).map_or(&[][..], |h| &h[..count.min(h.len())]);
            let mut recs = Vec::with_capacity(head.len() + own.len());
            recs.extend_from_slice(head);
            recs.extend(own.iter());
            Some(merge::Prehashed::with_prefix(
                recs,
                prefix,
                fixed_for(sig, count).unwrap_or_default(),
                hashing,
            ))
        },
    );
    for ((i, _, _, _), p) in work.iter().zip(made) {
        let i = *i;
        if let Some(p) = p {
            sources[i] = SourceOrPrehashed::Prehashed(std::sync::Arc::new(p));
        }
    }
    lap("type sources");
    let prepared = merge::prepare_inputs_keeping(sources, hashing, hashes_kept);
    lap("types numbered");
    TypeWork {
        types,
        prepared,
        warnings,
        copied,
        last,
        servers: servers_now,
        pch_users,
        pch_fixed,
        sources: Vec::new(),
    }
}

/// Each input section's data CRC, as link.exe gives its section
/// contribution (`inputs`: (file, section), the file `u32::MAX` for what the
/// linker makes, whose CRC is 0), on every core.
///
/// Without `/OPT:ICF`, the checksum its object gives it ([`data_crc`]).
/// With it, what ICF hashed instead: the object's own checksum of the
/// section (the low half of its `.chks64` entry: the first 8 bytes of the
/// contents' SHA-256, which MSVC writes), else, for a section ICF may fold
/// (but a function's associated data other than its unwind data: LLVM's
/// exception tables), the first 4 bytes of the contents' SHA-256, and 0 for
/// the rest (link.exe hashes nothing else).
fn data_crcs(r: &Resolved, inputs: &[(u32, u32)]) -> Vec<u32> {
    let icf = r.config.icf();
    // (Each object's `.chks64` section, if it has one: found once.)
    let checksums: Vec<Option<&[u8]>> = if icf {
        turbonop_par::map_range(r.files.len(), 64, |f| match &r.files[f].kind {
            FileKind::Object { object, .. } => object
                .sections
                .iter()
                .find(|s| s.name(object) == b".chks64")
                .map(|s| s.data(object)),
            FileKind::Import { .. } => None,
        })
    } else {
        Vec::new()
    };
    turbonop_par::map_balanced(inputs, 256, |&(f, s)| {
        let Some(FileKind::Object { object, .. }) = r.files.get(f as usize).map(|x| &x.kind) else {
            return 0;
        };
        let Some(sec) = object.sections.get(s as usize) else {
            return 0;
        };
        if !icf {
            return data_crc(sec);
        }
        if let Some(Some(c)) = checksums.get(f as usize) {
            let at = 8 * s as usize;
            return c
                .get(at..at + 4)
                .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        }
        // (Not a function's other associated data, its exception tables in
        // .rdata: only its code and unwind data.)
        let associated_data = matches!(sec.comdat, Some(Selection::Associative(_)))
            && sec.characteristics & scn::MEM_EXECUTE == 0
            && !sec.name(object).starts_with(b".xdata");
        if !associated_data && crate::icf::is_candidate(r, f as usize, s as usize) {
            use sha2::Digest;
            let h = sha2::Sha256::digest(sec.data(object));
            return u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
        }
        0
    })
}

/// A section's data CRC in a PDB without `/OPT:ICF`, as link.exe has it: the
/// checksum in the section's definition, whatever its contents are. (The
/// PDB's own CRC-32 of them where a compiler made it, but for the padding
/// after a structure: MSVC's RTTI. MASM gives none, 0.) None for
/// uninitialized data.
fn data_crc(sec: &crate::object::Section) -> u32 {
    if sec.characteristics & scn::CNT_UNINITIALIZED_DATA == 0 {
        sec.checksum
    } else {
        0
    }
}

thread_local! {
    /// [`index_refs`]'s room for a record's index fields, kept on each
    /// thread (a few dozen at most).
    static REFS: std::cell::Cell<Vec<turbonop_codeview::type_refs::Ref>> =
        const { std::cell::Cell::new(Vec::new()) };
}

/// The type (`types`) and id (`ids`) indices, as `map` renumbers them, that
/// a debug subsection (`kind`, `data`) holds: its symbols' and its inlinee
/// lines'. (Not a simple type's, below 0x1000: no record, never a root;
/// most of a function's locals'.)
fn index_refs(
    kind: u32,
    data: &[u8],
    map: &IndexMap,
    refs: &mut Vec<turbonop_codeview::type_refs::Ref>,
    found: &mut dyn FnMut(u32, bool),
) {
    match kind {
        sub::SYMBOLS => {
            let mut at = 0usize;
            while at + 4 <= data.len() {
                let len = usize::from(u16::from_le_bytes([data[at], data[at + 1]]));
                let end = (at + 2 + len).min(data.len());
                if len < 2 {
                    break;
                }
                let k = u16::from_le_bytes([data[at + 2], data[at + 3]]);
                let body = &data[at + 4..end];
                refs.clear();
                let _ = turbonop_codeview::symbol_refs::refs(k, body, refs);
                for r in refs.iter() {
                    let o = r.offset as usize;
                    let Some(b) = body.get(o..o + 4) else {
                        continue;
                    };
                    let ti = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                    if ti < 0x1000 {
                        continue;
                    }
                    found(map.map(ti, r.id), r.id);
                }
                at = end;
            }
        }
        sub::INLINEE_LINES if data.len() >= 4 => {
            let extra = u32::from_le_bytes(data[0..4].try_into().expect("4")) == 1;
            let mut at = 4usize;
            while at + 12 <= data.len() {
                let ti = u32::from_le_bytes(data[at..at + 4].try_into().expect("4"));
                if ti >= 0x1000 {
                    found(map.map(ti, true), true);
                }
                at += 12;
                if extra && at + 4 <= data.len() {
                    let k = u32::from_le_bytes(data[at..at + 4].try_into().expect("4")) as usize;
                    at += 4 + 4 * k;
                }
            }
        }
        _ => {}
    }
}

/// Of the objects `unchanged` names (by file), those whose module can be
/// copied from the last PDB, which must be decided before the merge: an
/// object not copied takes part in it. Not an import library's own pieces
/// (the linker writes their modules' symbols itself), nor objects of one
/// name, as two members of a library may be, in this link or the last PDB
/// (`last`; which of its modules is whose isn't known); and none of x86's, whose frame data goes
/// to the DBI's new FPO stream, made each link from the relocated debug
/// sections.
fn copyable(r: &Resolved, unchanged: &[bool], last: &[u8]) -> Vec<bool> {
    if !unchanged.contains(&true) || has_x86(r) {
        return Vec::new();
    }
    let last = turbonop_pdb::Pdb::parse(last).ok();
    let Some(dbi) = last.as_ref().and_then(|p| p.dbi().ok()) else {
        return Vec::new();
    };
    let mut theirs: turbonop_hash::Map<_, u32> = turbonop_hash::Map::default();
    for m in dbi.modules() {
        *theirs.entry((m.name, m.object_name)).or_default() += 1;
    }
    let files: Vec<usize> = (0..r.files.len()).collect();
    let keys = turbonop_par::map_balanced(&files, 64, |&f| match r.files[f].kind {
        FileKind::Object { .. } => Some(module_key(&r.files[f].name)),
        FileKind::Import { .. } => None,
    });
    let mut named: turbonop_hash::Map<_, u32> = turbonop_hash::Map::default();
    for key in keys.iter().flatten() {
        *named.entry(key).or_default() += 1;
    }
    files
        .iter()
        .map(|&f| {
            unchanged.get(f) == Some(&true)
                && r.files[f].idata.is_none()
                && keys[f].as_ref().is_some_and(|k| {
                    named.get(k) == Some(&1) && theirs.get(&(&*k.0, &*k.1)) == Some(&1)
                })
        })
        .collect()
}

/// Whether the link is x86's, or has an object of x86's.
fn has_x86(r: &Resolved) -> bool {
    r.config.machine == Some(crate::config::Machine::X86)
        || r.files.iter().any(|f| {
            matches!(&f.kind, FileKind::Object { object, .. }
                if object.machine == turbonop_coff::Machine::I386)
        })
}

/// A file's module's name and object name, as its PDB names them: a
/// library member's, the member and the library; an object's, its path.
pub(crate) fn module_key(name: &str) -> (Vec<u8>, Vec<u8>) {
    match crate::diagnostic::library_and_member(name) {
        Some((library, member)) => (member.as_bytes().to_vec(), full_path(library).into_bytes()),
        None => {
            let abs = full_path(name).into_bytes();
            (abs.clone(), abs)
        }
    }
}

/// A PDB built: the file, warnings, and its type and id records' hashes
/// (for the next incremental link's merge; empty but in the incremental
/// layout).
pub struct BuiltPdb {
    pub written: PdbOut,
    /// The file its streams were written into as they were made, if they
    /// were (see [`turbonop_pdb_write::Ahead`]): the rest to be written
    /// into it ([`turbonop_pdb_write::Written::write_rest`]), then it
    /// finished.
    pub file: Option<Arc<crate::output::GrowingWriter>>,
    pub warnings: Vec<Diagnostic>,
    /// The type and id records' hashes (the incremental layout's).
    pub hashes: [Vec<u128>; 2],
    /// Each module's globals, by its key (name, NUL, object name): the
    /// incremental layout's, for a relink that copies the module.
    pub module_globals: Vec<crate::incremental::ModuleGlobals>,
    /// The last PDB, if this one is it updated, and how many type and id
    /// records it had (for the side files: appended to).
    pub last: Option<(crate::incremental::PdbKey, [u32; 2])>,
    /// The last link's modules' globals (see [`BuiltPdb::module_globals`]).
    pub kept_globals: Option<crate::incremental::KeptGlobals>,
    /// Where the globals and publics are in the PDB (the incremental
    /// layout's, for the next link's update).
    pub gsi: Option<crate::incremental::GsiState>,
    /// A patch's: the modules and the records kept once whose GSI state it
    /// changed (written as changes to the last).
    pub gsi_changes: Option<(Vec<Vec<u8>>, Vec<crate::incremental::Id>)>,
    /// A patch's type servers' hashes and indices, by path, to keep beside
    /// the PDB once it is written (`<pdb>.tsh`).
    pub servers: Vec<(String, crate::incremental::ServerHashes)>,
}

/// A PDB's bytes: a whole file, or an in-place update of the last one.
pub enum PdbOut {
    /// A whole file.
    Whole(Box<turbonop_pdb_write::Written>),
    /// The last link's PDB's update (an incremental relink's).
    Updated(turbonop_pdb_write::Updated),
}

/// A module's key in the kept globals (see [`BuiltPdb::module_globals`]).
fn globals_key(name: &[u8], obj: &[u8]) -> Vec<u8> {
    let mut k = name.to_vec();
    k.push(0);
    k.extend_from_slice(obj);
    k
}

/// The modules' keys in the kept globals ([`globals_key`]), each its own:
/// the second module of one name and object (as two members of a library
/// may be) and those after it have their number among them too.
#[derive(Clone, Default)]
struct ModuleKeys {
    /// The keys more than one module may have, and how many had it so far.
    repeated: turbonop_hash::Map<Vec<u8>, u32>,
}

impl ModuleKeys {
    /// Of modules of the names and objects `modules`.
    fn of<'m>(modules: impl Iterator<Item = (&'m [u8], &'m [u8])>) -> ModuleKeys {
        let mut seen: turbonop_hash::Set<(&[u8], &[u8])> = turbonop_hash::Set::default();
        ModuleKeys {
            repeated: modules
                .filter(|&m| !seen.insert(m))
                .map(|(name, obj)| (globals_key(name, obj), 0))
                .collect(),
        }
    }

    /// Whether more than one module may be `name` of `obj`.
    fn is_repeated(&self, name: &[u8], obj: &[u8]) -> bool {
        !self.repeated.is_empty() && self.repeated.contains_key(&globals_key(name, obj))
    }

    /// The key of the next module (in the PDB's order), `name` of `obj`.
    fn next(&mut self, name: &[u8], obj: &[u8]) -> Vec<u8> {
        let mut key = globals_key(name, obj);
        if let Some(had) = self.repeated.get_mut(&key) {
            if *had > 0 {
                key.push(0);
                key.extend_from_slice(had.to_string().as_bytes());
            }
            *had += 1;
        }
        key
    }
}

/// `globals` (a module's, whole records) with each reference's module
/// (S_PROCREF, S_DATAREF, S_LPROCREF: 1-based) set to `m + 1`.
fn set_module(globals: &mut [u8], m: u16) {
    let mut at = 0usize;
    while at + 4 <= globals.len() {
        let len = usize::from(u16::from_le_bytes([globals[at], globals[at + 1]]));
        if len < 2 {
            break;
        }
        let kind = u16::from_le_bytes([globals[at + 2], globals[at + 3]]);
        // (Kind, then the name's checksum, the symbol's offset, the module.)
        if matches!(kind, 0x1125..=0x1127) && at + 14 <= globals.len() {
            globals[at + 12..at + 14].copy_from_slice(&(m + 1).to_le_bytes());
        }
        at += 2 + len;
    }
}

/// The GUID and age of the PDB at `path`, if there is one there to read.
fn previous_identity(path: &Path) -> Option<([u8; 16], u32)> {
    let map = turbonop_mmap::Mmap::open(path).ok()?;
    let pdb = turbonop_pdb::Pdb::parse(&map).ok()?;
    let info = pdb.info();
    Some((info.guid(), info.age()))
}

/// Whether `name` is a function override's (`memcpy_$fo$`) or its
/// default's (`memcpy_$fo_default$`): link.exe lists neither in the PDB.
fn is_override(name: &[u8]) -> bool {
    name.ends_with(b"_$fo$") || name.ends_with(b"_$fo_default$")
}

/// The flags (`CV_PUBSYMFLAGS`) of a public whose symbol has type `ty`:
/// whether it's a function's. (There's a flag for code too, which link.exe
/// never sets.)
pub fn public_flags(ty: u16) -> u32 {
    function_flag(is_function_type(ty))
}

/// Whether a symbol's type is a function's.
fn is_function_type(ty: u16) -> bool {
    ty & 0xF0 == 0x20
}

fn function_flag(function: bool) -> u32 {
    if function { 2 } else { 0 }
}

/// A public's name longer than this is warned about, as link.exe does.
const LONG_NAME: usize = 0xF000;

/// How much of such a name is shown.
const LONG_NAME_SHOWN: usize = 64;

/// The publics: every external definition in the image, the thunks, and the import address table's entries.
/// `None` if a name is too long for a PDB (which `warnings` then say).
fn image_publics(
    r: &Resolved,
    l: &Layout,
    image: &Image<'_>,
    warnings: &mut Vec<Diagnostic>,
) -> Option<Vec<Public>> {
    // 7. Publics: every external definition in the image, the thunks,
    // and the import address table's entries.
    // (Which globals an object's symbol says are functions, by its type: a
    // label in an assembler's code isn't one, and link.exe gives it no
    // flag, not that for code.)
    let functions: Vec<AtomicBool> = r.globals.iter().map(|_| AtomicBool::new(false)).collect();
    // (Each file's, on every core, in the files' order.)
    // (And those with a very long name, seldom any: said after.)
    let long_names: std::sync::Mutex<Vec<(usize, Vec<u8>)>> = std::sync::Mutex::default();
    let note_length = |f: usize, name: &[u8]| {
        if name.len() > LONG_NAME {
            long_names
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((f, name.to_vec()));
        }
    };
    let files: Vec<usize> = (0..r.files.len()).collect();
    let per_file: Vec<Vec<Public>> = turbonop_par::map_balanced(&files, 16, |&f| {
        let file = &r.files[f];
        let mut publics = Vec::new();
        match &file.kind {
            FileKind::Object {
                object,
                globals: gl,
                ..
            } => {
                for (i, s) in object.symbols.iter().enumerate() {
                    let g = gl[i];
                    if g == crate::resolve::NONE {
                        continue;
                    }
                    let function = is_function_type(s.ty);
                    let SymbolKind::Defined { section, value } = s.kind else {
                        if function
                            && matches!(s.kind, SymbolKind::Common(_) | SymbolKind::Absolute(_))
                        {
                            functions[g as usize].store(true, Ordering::Relaxed);
                        }
                        continue;
                    };
                    let mine = matches!(r.globals[g as usize].def, Def::Section { file, section: sec, value: v } if file as usize == f && sec == section && v == value);
                    if !mine {
                        continue;
                    }
                    if function {
                        functions[g as usize].store(true, Ordering::Relaxed);
                    }
                    if is_override(s.name(object)) {
                        continue;
                    }
                    let Some(rva) = image.rva_of(g) else { continue };
                    let (segment, offset) = image.section_offset(rva);
                    note_length(f, s.name(object));
                    publics.push(Public {
                        name: s.name(object).into(),
                        flags: function_flag(function),
                        segment,
                        offset,
                    });
                }
            }
            FileKind::Import { address, thunk, .. } => {
                for (g, flags) in [(Some(*address), 0), (*thunk, 2)] {
                    let Some(g) = g else { continue };
                    if let Some(rva) = image.rva_of(g) {
                        let (segment, offset) = image.section_offset(rva);
                        note_length(f, r.globals[g as usize].name);
                        publics.push(Public {
                            name: r.globals[g as usize].name.into(),
                            flags,
                            segment,
                            offset,
                        });
                    }
                }
            }
        }
        publics
    });
    // (Moved, not cloned as `concat` would.)
    let mut publics: Vec<Public> = Vec::with_capacity(per_file.iter().map(Vec::len).sum());
    for list in per_file {
        publics.extend(list);
    }
    // Commons; names that are aliases (`/ALTERNATENAME`, weak externals),
    // at their targets'; absolute symbols, in the section after the last
    // (as link.exe lists them), an object's or the linker's own (the
    // `/GUARD` tables' counts, and the addresses of those there aren't).
    let absolute = u16::try_from(l.sections.len() + 1).unwrap_or(u16::MAX);
    // link.exe's own absolute zero.
    let absolute_zero = r.config.symbol(b"__AbsoluteZero");
    if !r.names.contains_key(&absolute_zero[..])
        && r.names
            .get(&r.config.symbol(b"_load_config_used")[..])
            .is_some_and(|g| image.rva_of(g).is_some())
    {
        publics.push(Public {
            name: absolute_zero.into(),
            flags: 0,
            segment: absolute,
            offset: 0,
        });
    }
    // (An alias is a function if what it names is.)
    let is_function = |g: u32| {
        let g = image.unaliased(g);
        functions[g as usize].load(Ordering::Relaxed)
            || matches!(r.globals[g as usize].def, Def::ImportThunk(_))
    };
    // (Each stretch of the globals' on every core, in order.)
    const STRETCH: usize = 1 << 16;
    let stretches: Vec<Vec<Public>> =
        turbonop_par::map_range(r.globals.len().div_ceil(STRETCH), 1, |k| {
            let mut publics = Vec::new();
            let end = ((k + 1) * STRETCH).min(r.globals.len());
            for (g, global) in r.globals.iter().enumerate().take(end).skip(k * STRETCH) {
                let listed = match global.def {
                    Def::Common { .. } | Def::Alias(_) | Def::LocalImport(_) | Def::Absolute(_) => {
                        !is_override(global.name)
                    }
                    Def::Synthetic(s) => {
                        s != crate::resolve::Synthetic::ImageBase
                            && global.referenced_by != crate::resolve::NONE
                    }
                    _ => false,
                };
                if !listed {
                    continue;
                }
                let g = crate::n32(g);
                let (segment, offset) = match (image.global_place(g).0, &global.def) {
                    (crate::write::Target::Rva(rva), _) => image.section_offset(rva),
                    // (Not an alias of one.)
                    (crate::write::Target::Absolute(v), Def::Absolute(_) | Def::Synthetic(_)) => {
                        (absolute, u32::try_from(v).unwrap_or(u32::MAX))
                    }
                    _ => continue,
                };
                // (By an object that names it, if one does.)
                note_length(global.referenced_by as usize, global.name);
                publics.push(Public {
                    name: global.name.into(),
                    flags: function_flag(is_function(g)),
                    segment,
                    offset,
                });
            }
            publics
        });
    for s in stretches {
        publics.extend(s);
    }
    // The import descriptors' symbols, as an import library's descriptor
    // objects define them: each DLL's directory entry, the null entry, and
    // each DLL's address table's last (null) entry.
    if let Some(dir) = l
        .chunks
        .iter()
        .find(|c| c.kind == ChunkKind::ImportDirectory)
    {
        let mut push = |name: Vec<u8>, rva: u32| {
            let (segment, offset) = image.section_offset(rva);
            note_length(usize::MAX, &name);
            publics.push(Public {
                name: name.into(),
                flags: 0,
                segment,
                offset,
            });
        };
        for (slot, &d) in l.directory_order.iter().enumerate() {
            let dll = &l.dlls[d as usize];
            let stem = match dll.name.iter().rposition(|&b| b == b'.') {
                Some(p) => &dll.name[..p],
                None => dll.name,
            };
            push(
                [b"__IMPORT_DESCRIPTOR_".as_slice(), stem].concat(),
                dir.rva + 20 * crate::n32(slot),
            );
            if let Some(iat) = l
                .chunks
                .iter()
                .find(|c| c.kind == ChunkKind::ImportAddresses(d))
            {
                push(
                    [b"\x7f".as_slice(), stem, b"_NULL_THUNK_DATA"].concat(),
                    iat.rva + l.pointer * crate::n32(dll.imports.len()),
                );
            }
        }
        if let Some(null) = l
            .chunks
            .iter()
            .find(|c| c.kind == ChunkKind::NullImportDescriptor)
        {
            push(b"__NULL_IMPORT_DESCRIPTOR".to_vec(), null.rva);
        }
    }
    let mut long_names = long_names
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    long_names.sort();
    for (f, name) in long_names {
        let shown = format!("{}...", String::from_utf8_lossy(&name[..LONG_NAME_SHOWN]));
        let length = name.len();
        let about = |e: Diagnostic| match r.files.get(f) {
            Some(file) => e.about(&file.name),
            None => e,
        };
        warnings.push(about(Diagnostic::warning(
            Code::LONG_NAME,
            format!("'{shown}' is a name of {length} bytes: some debuggers can't read it"),
        )));
        if length > turbonop_pdb_write::gsi::LONGEST_NAME {
            warnings.push(about(Diagnostic::error(
                Code::NAME_TOO_LONG,
                format!("'{shown}' is a name of {length} bytes: too long for a PDB"),
            )));
            return None;
        }
    }
    Some(publics)
}

/// Builds the PDB for the image `image` (laid out as `l`), its types begun
/// (`work`, [`types`]). Returns the file, its GUID and age, and warnings;
/// or what is wrong, the warnings before it and the error that ends the link.
pub fn build(
    r: &Resolved,
    l: &Layout,
    image: &Image<'_>,
    pdb_path: &Path,
    work: TypeWork,
    read_ahead: Option<(crate::incremental::PdbKey, crate::incremental::GsiState)>,
    ilk: Option<&Arc<Ilk>>,
) -> Result<BuiltPdb, Vec<Diagnostic>> {
    let not_made = |e: String| {
        let message = format!("program database '{}': {e}", pdb_path.display());
        vec![Diagnostic::error(Code::CANNOT_WRITE_PDB, message)]
    };
    let TypeWork {
        types,
        prepared,
        mut warnings,
        last: last_pdb,
        copied,
        servers: _,
        pch_users: _,
        pch_fixed: _,
        sources: pdb_sources,
    } = work;
    // (The last PDB's modules, by key, for those copied.)
    let last_parsed = last_pdb
        .as_deref()
        .and_then(|d| turbonop_pdb::Pdb::parse(d).ok());
    let last_dbi = last_parsed.as_ref().and_then(|p| p.dbi().ok());
    let last_modules: turbonop_hash::Map<(Vec<u8>, Vec<u8>), usize> = last_dbi
        .as_ref()
        .map(|d| {
            d.modules()
                .iter()
                .enumerate()
                .map(|(i, m)| ((m.name.to_vec(), m.object_name.to_vec()), i))
                .collect()
        })
        .unwrap_or_default();
    // (A whole PDB's streams written into its file as they're made: not
    // held until all are. Where the file can't be made so, held.)
    let file = last_pdb
        .is_none()
        .then(|| {
            crate::output::GrowingWriter::create(pdb_path)
                .ok()
                .map(Arc::new)
        })
        .flatten();
    let mut ahead = file.as_ref().and_then(|f| {
        let sink: Arc<dyn turbonop_pdb_write::Sink> = f.clone();
        turbonop_pdb_write::Ahead::new(sink, r.config.pdb_page_size)
    });
    let file = file.filter(|_| ahead.is_some());
    let source_count = prepared.source_count();
    // What each object's module is made of, in their order: a file each, but
    // for the object generated for /GL objects. (By index, for work split by
    // size as threads finish theirs. What follows is each unit's, but for
    // `module_of`, each file's.)
    let Units {
        list: units,
        before_exports,
        of_generated,
    } = Units::of(r);
    let n = units.len();
    let files: Vec<usize> = (0..n).collect();
    // The publics, and (but for an update of the last PDB's GSI) their
    // part of the GSI, made on a thread of their own while the rest is.
    let incremental = r.config.turbonop.incremental;
    let Some(publics) = image_publics(r, l, image, &mut warnings) else {
        return Err(warnings);
    };
    let publics_hash = incremental.then(|| crate::incremental::publics_hash(&publics));
    let (publics, publics_made) = if ilk.is_none() || last_pdb.is_none() {
        let made = std::thread::spawn(move || turbonop_pdb_write::gsi::publics_made(publics));
        (Vec::new(), Some(made))
    } else {
        (publics, None)
    };
    // (Each module copied from the last PDB: its module there, and its
    // stream, as [`copyable`] decided before the merge. Decided once: a
    // copied module's debug sections aren't relocated.)
    // (Each object's module's key: its name and object name. Objects of
    // one key are one module, as link.exe makes them: an import library's
    // descriptor objects, say.)
    let mut keys: Vec<Option<(Vec<u8>, Vec<u8>)>> =
        turbonop_par::map_balanced(&units, 64, Unit::module_key);
    let mut module_keys = ModuleKeys::of(
        keys.iter()
            .flatten()
            .map(|(name, obj)| (name.as_slice(), obj.as_slice())),
    );
    let copy_from = turbonop_par::map_balanced(&files, 16, |&f| {
        if !copied.get(units[f].index).copied().unwrap_or(false) {
            return None;
        }
        let p = last_parsed.as_ref()?;
        let &old = last_modules.get(keys[f].as_ref()?)?;
        let om = last_dbi.as_ref()?.modules().get(old)?;
        Some((om, p.module_stream(om).ok()??))
    });
    let timing = r.config.time_detail;
    let mut last = std::time::Instant::now();
    let mut lap = |what: &str| {
        if timing {
            eprintln!(
                "pdb: {what}: {:.1} ms",
                last.elapsed().as_secs_f64() * 1000.0
            );
        }
        last = std::time::Instant::now();
    };
    // (The patches that relocate object `f`'s section `s`.)
    let patches_into = |f: u32, s: u32, patches: &mut Vec<Patch>| {
        let first = patches.len();
        image.relocation_patches_into(f, s, patches);
        // (Checked, in a debug build: the patches relocate it as
        // `relocated` does.)
        if cfg!(debug_assertions)
            && let FileKind::Object { object, .. } = &r.files[f as usize].kind
        {
            let mut patched = object.sections[s as usize].data(object).to_vec();
            PatchList(&patches[first..]).apply(0, &mut patched);
            assert_eq!(patched, image.relocated(f, s));
        }
    };
    // 1. Each object's debug sections (their patches made as each module
    // is built), in parallel.
    let debug: Vec<Option<ObjectDebug>> = turbonop_par::map_balanced(&files, 1, |&f| {
        let unit = &units[f];
        let FileKind::Object { object, .. } = &unit.file.kind else {
            return None;
        };
        let file = crate::n32(unit.index);
        let chunks = &l.section_chunks[unit.index];
        if copy_from[f].is_some() {
            return None;
        }
        if matches!(types[f], Types::Lost) {
            return Some(ObjectDebug::default());
        }
        Some(object_debug(
            object,
            unit.sections(object),
            &|s| chunks.get(s).is_some_and(|&c| c != u32::MAX),
            &|s, patches| {
                patches_into(file, crate::n32(s), patches);
                Cow::Borrowed(object.sections[s].data(object))
            },
            Some(file),
        ))
    });

    lap("relocate debug sections");
    // (The objects' FPO records (x86's `.debug$F`), in order of their RVA,
    // as link.exe writes the DBI's FPO stream.)
    let mut fpo: Vec<[u8; 16]> = debug
        .iter()
        .flatten()
        .flat_map(|d| d.fpo.as_chunks::<16>().0.iter().copied())
        .collect();
    fpo.sort_by_key(|r| u32::from_le_bytes(r[0..4].try_into().expect("4")));
    // Modules: one per object (ids from 0), but one for the objects of one
    // name and object name (link.exe's: an import library's descriptor,
    // null descriptor and null thunk objects, its module where the first
    // was loaded, their symbols one after another); then each DLL's (its
    // import descriptor's, if no object made it) and its imports', then
    // `* Linker *`. (Merged only where the later objects bring symbols
    // alone, and the same types: else each is a module of its own.)
    let lead: Vec<usize> = {
        let same_types = |a: usize, b: usize| match (&types[a], &types[b]) {
            (Types::None | Types::Lost, Types::None | Types::Lost) => true,
            (Types::Source(x), Types::Source(y)) | (Types::Server(x), Types::Server(y)) => x == y,
            _ => false,
        };
        let symbols_alone = |f: usize| {
            debug[f]
                .as_ref()
                .is_none_or(|d| d.subsections.iter().all(|s| s.0 == sub::SYMBOLS))
        };
        let mut first: turbonop_hash::Map<&(Vec<u8>, Vec<u8>), usize> =
            turbonop_hash::Map::default();
        (0..n)
            .map(|f| {
                let Some(k) = keys[f].as_ref() else {
                    return f;
                };
                match first.get(k) {
                    Some(&a) if same_types(a, f) && symbols_alone(f) => a,
                    Some(_) => f,
                    None => {
                        first.insert(k, f);
                        f
                    }
                }
            })
            .collect()
    };
    // (The export object's module too, where link.exe loads the object: if
    // the image exports anything.)
    let mut export_module = None;
    let module_of_unit: Vec<Option<u16>> = {
        // (The objects', the export object's, and the DLLs' and the
        // linker's: two for each DLL at most, and one.)
        let objects = (0..n).filter(|&f| keys[f].is_some() && lead[f] == f);
        if let Some(e) = too_many_modules(objects.count() + 1 + 2 * l.dlls.len() + 1) {
            warnings.push(e);
            return Err(warnings);
        }
        let mut next = 0u16;
        let mut ids: Vec<Option<u16>> = vec![None; n];
        let exports = l.exports.is_some()
            && l.chunks
                .iter()
                .any(|c| c.kind == ChunkKind::Exports && c.size != 0);
        for f in 0..=n {
            if f == before_exports && exports {
                export_module = Some(next);
                next = next.saturating_add(1);
            }
            if f == n {
                break;
            }
            if keys[f].is_none() {
                continue;
            }
            ids[f] = if lead[f] == f {
                let m = next;
                next = next.saturating_add(1);
                Some(m)
            } else {
                ids[lead[f]]
            };
        }
        ids
    };
    // (Each file's: the generated object's, what no one /GL object gave's;
    // each of its sections' own, below.)
    let mut module_of: Vec<Option<u16>> = vec![None; r.files.len()];
    for (unit, &module) in units.iter().zip(&module_of_unit) {
        module_of[unit.index] = module;
    }
    let module_of_section = |f: u32, s: u32| -> Option<u16> {
        if !of_generated.is_empty() && r.files[f as usize].name == crate::resolve::LTCG_FILE {
            return module_of_unit[*of_generated.get(s as usize)? as usize];
        }
        module_of[f as usize]
    };
    // (Each merged module's lead's debug information: its own, then its
    // other objects', in order.)
    let mut debug = debug;
    for f in 0..n {
        let a = lead[f];
        if a == f {
            continue;
        }
        let Some(more) = debug[f].take() else {
            continue;
        };
        if let Some(d) = debug[a].as_mut() {
            let base = d.sections.len();
            d.subsections.extend(
                more.subsections
                    .into_iter()
                    .map(|(k, s, r)| (k, s + base, r)),
            );
            d.cut_off.extend(more.cut_off.iter().map(|s| s + base));
            // (Their patches' runs, after the lead's.)
            let at = crate::n32(d.patches.len());
            d.sections.extend(
                more.sections
                    .into_iter()
                    .map(|(data, run, origin)| (data, run.start + at..run.end + at, origin)),
            );
            d.patches.extend(more.patches);
        }
    }
    // The merge keeps only what the image's symbols refer to (as link.exe
    // prunes): the indices each object's symbols and inlinee lines hold,
    // found on every core once the sources' maps exist.
    // (And, as link.exe keeps them, the types of what /OPT:REF or /OPT:ICF
    // left out: the symbols of a COMDAT that won but isn't in the image
    // name types the PDB keeps, though its symbols aren't in its module.)
    // (Each index claimed as it's found: only its first finding kept.)
    let roots = |maps: &[IndexMap], claim: &merge::Claim| -> Vec<Vec<(bool, u32)>> {
        let none = IndexMap::default();
        // (A list for each few files, not each file; threads take them as
        // they finish.)
        let batches: Vec<&[usize]> = files.chunks(8).collect();
        turbonop_par::map_balanced(&batches, 1, |batch| {
            let mut claimed = Vec::new();
            for &f in *batch {
                let Some(d) = debug[f].as_ref() else {
                    continue;
                };
                let mut found = |ti: u32, id: bool| claimed.extend(claim.claim(ti, id));
                let map = match types[f] {
                    Types::Source(s) | Types::Server(s) => &maps[s],
                    Types::None | Types::Lost => &none,
                };
                // (A record's index fields: room kept on each thread, file to
                // file.)
                let mut refs = REFS.take();
                for (kind, data) in d.subs() {
                    index_refs(kind, data, map, &mut refs, &mut found);
                }
                let unit = &units[f];
                if let FileKind::Object { object, kept, .. } = &unit.file.kind {
                    let chunks = &l.section_chunks[unit.index];
                    let placed = |s: usize| chunks.get(s).is_some_and(|&c| c != u32::MAX);
                    for s in unit.sections(object) {
                        let sec = &object.sections[s];
                        if sec.name(object) != b".debug$S" || kept_debug(object, &placed, s) {
                            continue;
                        }
                        let Some(Selection::Associative(parent)) = sec.comdat else {
                            continue;
                        };
                        if !kept.get(parent as usize).copied().unwrap_or(false) {
                            continue;
                        }
                        // (Not relocated: only their index fields are read.)
                        let data = sec.data(object);
                        for (kind, range) in Subsections::of(data) {
                            index_refs(kind, &data[range], map, &mut refs, &mut found);
                        }
                    }
                }
                REFS.set(refs);
            }
            claimed
        })
    };
    // (In the incremental layout, nothing is pruned: every record is kept,
    // so that each keeps its index from one link to the next.)
    // (What the steps before left free (the merge's numbering's tables)
    // given back to the system: the link's peak, its records made next,
    // not on top of it.)
    if let Some(&give_back) = crate::GIVE_BACK_FREED.get() {
        turbonop_par::on_every_thread_soon(give_back);
    }
    lap("freed memory given back");
    // (The types' records, in a whole PDB written into its file as they
    // are made, not held: 2.2 GB on chrome.dll.)
    let mut merged = if incremental {
        prepared.finish_all()
    } else if let Some(a) = ahead.as_mut() {
        prepared.finish_claiming_into(roots, &a.records_out())
    } else {
        prepared.finish_claiming(roots)
    };
    lap("merge");
    // (Each record's hash, for the next incremental link's merge; else
    // given back now, not held to the end: 0.33 GB on chrome.dll.)
    let record_hashes = if incremental {
        std::mem::take(&mut merged.hashes)
    } else {
        merged.hashes = Default::default();
        Default::default()
    };
    for (i, m) in merged.maps.iter().enumerate() {
        if let Some(e) = &m.error {
            let warning = Diagnostic::warning(
                Code::PDB_NOT_FOUND,
                format!("{e}; its types are not in the PDB"),
            );
            // (A type server's: by the first object that uses it.)
            let object = types
                .iter()
                .position(|t| matches!(t, Types::Source(s) | Types::Server(s) if *s == i));
            warnings.push(match object {
                Some(f) => warning.about(units[f].name()),
                None => warning,
            });
        }
    }
    // The kept UDTs' source lines, as link.exe writes them:
    // LF_UDT_MOD_SRC_LINE, the file's name in /names, and the module (the
    // first object of the record's source).
    let mut names = StringTable::default();
    // (In the incremental layout, the last PDB's strings first, at their
    // offsets: `/names` append-only, so that what holds an offset into it
    // keeps it.)
    if let Some(pdb) = &last_parsed
        && let Ok(old) = pdb.names()
    {
        let mut strings: Vec<(u32, &[u8])> = old.iter().collect();
        strings.sort_unstable_by_key(|s| s.0);
        for (_, s) in strings {
            names.insert(s);
        }
    }
    {
        let mut source_module = vec![u16::MAX; source_count];
        for (f, t) in types.iter().enumerate() {
            if let (Types::Source(s) | Types::Server(s), Some(m)) = (t, module_of_unit[f])
                && source_module[*s] == u16::MAX
            {
                source_module[*s] = m;
            }
        }
        let mut lines = std::mem::take(&mut merged.src_lines);
        let line_names = std::mem::take(&mut merged.src_names);
        // (Not in the incremental layout: appended after the ids each link,
        // they would take the next link's new ids' places. Its source lines
        // are left out for now, as link.exe defers an incremental link's.)
        if incremental {
            lines.clear();
        }
        let ids = &mut merged.ids;
        ids.offsets.reserve(lines.len());
        ids.hashes.reserve(lines.len());
        ids.sources.reserve(lines.len());
        ids.records.reserve(lines.len() * 20);
        // (The last name's offset kept: a run of lines names one file.)
        let mut last: Option<(std::ops::Range<u32>, u32)> = None;
        for (udt, file, line, source) in lines {
            let module = source_module.get(source as usize).copied().unwrap_or(0);
            let name = match &last {
                Some((r, name)) if *r == file => *name,
                _ => {
                    let name = names.insert(&line_names[file.start as usize..file.end as usize]);
                    last = Some((file, name));
                    name
                }
            };
            // (Made in place, at the records' end: no record of its own.)
            let mut n = [0u8; 20];
            n[0..2].copy_from_slice(&18u16.to_le_bytes());
            n[2..4].copy_from_slice(&0x1607u16.to_le_bytes());
            n[4..8].copy_from_slice(&udt.to_le_bytes());
            n[8..12].copy_from_slice(&name.to_le_bytes());
            n[12..16].copy_from_slice(&line.to_le_bytes());
            n[16..18].copy_from_slice(&module.wrapping_add(1).to_le_bytes());
            n[18..20].copy_from_slice(&[0xF2, 0xF1]);
            ids.offsets.push(crate::n32(ids.records.len()));
            ids.hashes.push(turbonop_pdb_write::streams::type_hash(&n));
            ids.sources.push(source);
            ids.records.extend_from_slice(&n);
        }
    }
    // (Appended to the last PDB's: the records it has aren't in `merged`,
    // but read from it, one by one, when wanted.)
    let merged_known = merged.known;
    let last_msf = last_pdb
        .as_deref()
        .filter(|_| merged_known != [0, 0])
        .and_then(|d| turbonop_pdb::Msf::parse(d).ok());
    let lookups = TypeLookups::new(&mut merged, last_msf.as_ref());
    // (The type and id records read no more (what the modules look up in
    // them taken above): written into the file now, first, on a thread of
    // their own, and given back, while the modules and the rest are made.)
    if let Some(a) = ahead.as_mut() {
        a.write_types(&mut merged);
    }
    let func_type = |id: u32| lookups.func_type(id);
    let filtered = |buffer: &[u8]| lookups.filtered(buffer);
    let none = IndexMap::default();
    let map_of = |f: usize| -> &IndexMap {
        match types[f] {
            Types::Source(s) | Types::Server(s) => &merged.maps[s],
            Types::None | Types::Lost => &none,
        }
    };

    // (The last link's PDB, and its modules' globals, if they are its.)
    let last_key = last_parsed.as_ref().map(|p| crate::incremental::PdbKey {
        guid: p.info().guid(),
        age: p.info().age(),
    });
    let last_globals = last_key
        .zip(ilk)
        .and_then(|(k, i)| crate::incremental::load_globals(&i.side(kind::GLOBALS), k));
    // (The last PDB's globals and publics, where they are in it: if worth
    // it, updated rather than made afresh.)
    // (Read ahead while the image was laid out, if it was.)
    let last_gsi = last_key
        .filter(|_| last_globals.is_some())
        .and_then(|k| match read_ahead {
            Some((key, g)) if key == k => Some(g),
            _ => crate::incremental::load_gsi(&ilk?.side(kind::GSI), k),
        })
        .filter(crate::incremental::GsiState::worth_updating);
    lap("the last GSI's state read");
    let build = |&f: &usize| -> Option<Built> {
        let m = module_of_unit[f]?;
        // (A module the same as the last link's: its stream kept, its
        // globals the last link's, its module's number now; if they aren't
        // kept, its symbols run through again for them.)
        if let Some((om, ms)) = &copy_from[f] {
            let h = om.header;
            let old = om
                .stream()
                .map(|s| (s, h.sym_byte_size.get(), h.c13_byte_size.get()));
            let (name, obj) = units[f].module_key()?;
            let key = globals_key(&name, &obj);
            // (Its globals where they are in the last PDB, with its number
            // as it was: not needed here.)
            let in_gsi = last_gsi
                .as_ref()
                .and_then(|g| g.modules.get(&key))
                .is_some_and(|g| g.index == m);
            let kept_globals = old
                .and(last_globals.as_ref())
                .and_then(|l| l.get(&key))
                .map(|g| {
                    if in_gsi {
                        return Vec::new();
                    }
                    let mut g = g.to_vec();
                    set_module(&mut g, m);
                    g
                });
            let in_gsi = in_gsi && kept_globals.is_some();
            let mut stream = ModuleStream::default();
            let mut checksums = Vec::new();
            for (kind, data) in ms.subsections() {
                match kind {
                    sub::CHECKSUMS if checksums.is_empty() => checksums = data.to_vec(),
                    sub::CHECKSUMS => {}
                    _ if kept_globals.is_some() => {}
                    _ => stream.add_subsection(kind, data),
                }
            }
            if kept_globals.is_none() {
                stream.add_symbols(ms.symbol_bytes(), &|ti, _| ti, &|t| t, m);
                stream.globals = filtered(&stream.globals);
            }
            return Some(Built {
                stream,
                strings: Vec::new(),
                checksums,
                frames: Vec::new(),
                cut_off: 0,
                copied: true,
                old: old.filter(|_| kept_globals.is_some()),
                kept_globals,
                in_gsi,
            });
        }
        let d = debug[f].as_ref()?;
        Some(PATCHES.with_borrow_mut(|(list, runs)| {
            let d = d.patched(&patches_into, list, runs);
            module_built(&d, map_of(f), &func_type, m, &|g| lookups.wanted(g))
        }))
    };

    // 4. File checksums' names into /names (in order), and each module's
    // source files.
    // (By batches of objects, in order: each batch's modules built on every
    // core, then finished here in order (their file names into `/names`),
    // placed in the PDB's file, and written on a thread of its own while
    // the next batch is built; their records then given back, for the
    // next batch's. Only a few batches' streams are held at once, not all
    // of a link's: chrome.dll's 3.4 GB.)
    let mut modules: Vec<(ModuleInfo, Option<ModuleStreamDone>)> = Vec::new();
    let mut module_globals: Vec<crate::incremental::ModuleGlobals> = Vec::new();
    let mut new_fpo = Vec::new();
    // (By module with a stream: the last PDB's stream, if kept.)
    let mut kept: Vec<Option<u32>> = Vec::new();
    let mut globals: Vec<Vec<u8>> = Vec::new();
    let mut gsi_modules: Vec<GsiModule> = Vec::new();
    let mut unknown = Vec::new();
    let module_writer = ahead.as_ref().map(|a| ModuleWriter::start(a.handle()));
    for batch in files.chunks(MODULE_BATCH) {
        let built = turbonop_par::map_balanced(batch, 1, build);
        let first_new = modules.len();
        for (b, &f) in built.into_iter().zip(batch) {
            let Some(m) = module_of_unit[f] else {
                continue;
            };
            // (A merged module's other objects: in its lead's.)
            if lead[f] != f {
                continue;
            }
            if export_module.is_some_and(|e| usize::from(e) == modules.len()) {
                modules.push(export_object_module(r, l, &mut names));
                kept.push(None);
            }
            // (Its names: made at the start, but for an import's; taken, as
            // they're wanted no more.)
            let (module_name, obj_name) = keys[f].take().unwrap_or_default();
            let mut info = ModuleInfo {
                name: module_name,
                obj: obj_name,
                first: Contrib::NONE,
                ..ModuleInfo::default()
            };
            let _ = m;
            let Some(mut b) = b else {
                modules.push((info, None));
                continue;
            };
            // (A copied module's checksums and file statics name `/names`'
            // offsets already, the last PDB's, kept: its files, by them.)
            if b.copied {
                let old_names = last_parsed.as_ref().and_then(|p| p.names().ok());
                let c = &b.checksums;
                let mut at = 0usize;
                while at + 6 <= c.len() {
                    let off = u32::from_le_bytes(c[at..at + 4].try_into().expect("4"));
                    let len = usize::from(c[at + 4]);
                    let name = old_names
                        .as_ref()
                        .and_then(|n| n.get(off))
                        .unwrap_or_default();
                    info.files.push(name);
                    at = (at + 6 + len).next_multiple_of(4);
                }
                if !c.is_empty() {
                    b.stream.add_subsection(sub::CHECKSUMS, c);
                }
            }
            for _ in 0..b.cut_off {
                warnings.push(damaged_debug_info(units[f].name()));
            }
            if !b.copied && b.stream.is_malformed() {
                let message = "debug information makes no sense: a function's or block's symbols don't begin and end in turn, or one is too long";
                warnings.push(
                    Diagnostic::error(Code::BAD_DEBUG_INFORMATION, message.to_owned())
                        .about(units[f].name()),
                );
                return Err(warnings);
            }
            finish_module(
                &mut b,
                &mut names,
                &mut info.files,
                &mut new_fpo,
                &mut unknown,
            );
            // (A copied module's globals, as the last link kept them, its
            // module's number now; and each module's kept, for the next.)
            let mut unchanged = false;
            if let Some(g) = b.kept_globals.take() {
                b.stream.globals = g;
                unchanged = true;
            }
            let key = module_keys.next(&info.name, &info.obj);
            if incremental {
                module_globals.push(crate::incremental::ModuleGlobals {
                    key: key.clone(),
                    records: if unchanged {
                        Vec::new()
                    } else {
                        b.stream.globals.clone()
                    },
                    unchanged,
                });
            }
            // (Each module's globals for the GSI: where they are in the last
            // PDB, or the buffer of them, if any.)
            let buffer = (!b.stream.globals.is_empty()).then_some(globals.len());
            gsi_modules.push((key, m, (!b.in_gsi).then_some(buffer)));
            if !b.stream.globals.is_empty() {
                globals.push(std::mem::take(&mut b.stream.globals));
            }
            // (A copied module's stream kept as the last PDB has it: its
            // sizes, its stream's number among those kept.)
            if let Some((old, sym, c13)) = b.old {
                info.sym_bytes = sym;
                info.c13_bytes = c13;
                kept.push(Some(old));
                modules.push((info, Some(ModuleStreamDone::Bytes(Vec::new()))));
                continue;
            }
            if b.stream.is_empty() {
                modules.push((info, None));
                continue;
            }
            info.sym_bytes = b.stream.sym_bytes();
            info.c13_bytes = b.stream.c13_bytes();
            kept.push(None);
            // (Placed in the file in order, so that it's the same each time.)
            let done = match ahead.as_mut() {
                Some(a) => {
                    let p = a.place(b.stream.stream_len());
                    ModuleStreamDone::Ahead(b.stream, p)
                }
                None => ModuleStreamDone::Stream(b.stream),
            };
            modules.push((info, Some(done)));
        }
        if let Some(w) = &module_writer {
            w.send(&mut modules[first_new..]);
        }
    }
    if let Some(w) = module_writer {
        w.finish();
    }
    if export_module.is_some_and(|e| usize::from(e) == modules.len()) {
        modules.push(export_object_module(r, l, &mut names));
        kept.push(None);
    }
    patches_given_back();
    lap("modules");
    // (The GSI made on a thread of its own from here, while the rest is:
    // its publics' part made already, or being made. The globals given
    // back with it.)
    let gsi_thread = publics_made.map(|made| {
        let globals = std::mem::take(&mut globals);
        std::thread::spawn(move || {
            let made = made.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
            let built = turbonop_pdb_write::gsi::build_with(made, &globals);
            (built, globals)
        })
    });
    // (The modules' buffers, written, given back to the system: the
    // streams' last parts are made next, not on top of them.)
    if let Some(&give_back) = crate::GIVE_BACK_FREED.get() {
        turbonop_par::on_every_thread_soon(give_back);
    }
    lap("freed memory given back again");
    let mut modules: Vec<(ModuleInfo, Option<StreamBytes>)> = {
        let mut list = modules;
        turbonop_par::for_each_chunk_mut(&mut list, 16, |chunk| {
            for (_, s) in chunk.iter_mut() {
                *s = match s.take() {
                    Some(ModuleStreamDone::Stream(st)) => {
                        Some(ModuleStreamDone::Bytes(st.finish()))
                    }
                    Some(ModuleStreamDone::Ahead(_, p)) => Some(ModuleStreamDone::Placed(p)),
                    other => other,
                };
            }
        });
        list.into_iter()
            .map(|(info, s)| {
                let bytes = s.map(|s| match s {
                    ModuleStreamDone::Bytes(b) => StreamBytes::Bytes(b),
                    ModuleStreamDone::Stream(st) => StreamBytes::Bytes(st.finish()),
                    ModuleStreamDone::Ahead(st, _) => StreamBytes::Bytes(st.finish()),
                    ModuleStreamDone::Placed(p) => StreamBytes::Placed(p),
                });
                (info, bytes)
            })
            .collect()
    };
    for k in unknown {
        warnings.push(Diagnostic::warning(Code::PDB_NOT_FOUND, format!("symbol records of kind {k:#06x} kept as they were (their index fields, if any, aren't renumbered)")));
    }

    lap("  names: modules' files");
    // 5. Each imported DLL's modules, as link.exe makes them: one named
    // for the DLL (the module of its import library's descriptor objects,
    // above, if they were loaded; else one made here), and an `Import:` for
    // each library its imports are from, with their records.
    let objects = modules.len();
    let dlls = l.dlls.len();
    // (Each DLL's descriptor and null thunk objects, by its name's stem,
    // the first loaded; and the null import descriptor's.)
    let mut pieces_of: turbonop_hash::Map<Vec<u8>, [Option<usize>; 2]> =
        turbonop_hash::Map::default();
    let mut null_descriptor = None;
    for f in 0..r.files.len() {
        if module_of[f].is_none() {
            continue;
        }
        match &r.files[f].idata {
            Some(IdataPiece::Descriptor(x)) => {
                pieces_of.entry(x.to_ascii_lowercase()).or_default()[0].get_or_insert(f);
            }
            Some(IdataPiece::NullThunk(x)) => {
                pieces_of.entry(x.to_ascii_lowercase()).or_default()[1].get_or_insert(f);
            }
            Some(IdataPiece::NullDescriptor) => {
                null_descriptor.get_or_insert(f);
            }
            None => {}
        }
    }
    // (Each DLL's, found once.)
    let dll_pieces: Vec<[Option<usize>; 2]> = l
        .dlls
        .iter()
        .map(|dll| {
            let stem = crate::resolve::dll_stem(dll.name).to_ascii_lowercase();
            pieces_of.get(&stem).copied().unwrap_or_default()
        })
        .collect();
    let piece = |d: usize, k: usize| dll_pieces.get(d).and_then(|p| p[k]);
    // (Each DLL's module: its descriptor's, or one made after the objects';
    // then the `Import:` modules, then `* Linker *`.)
    // (The DLLs in the import directory's order: each one's first
    // import's; any it doesn't list after.)
    let mut order: Vec<usize> = Vec::with_capacity(dlls);
    let mut listed = vec![false; dlls];
    for &d in &l.directory_order {
        if let Some(x) = listed.get_mut(d as usize)
            && !*x
        {
            *x = true;
            order.push(d as usize);
        }
    }
    order.extend((0..dlls).filter(|&d| !listed[d]));
    // (Those made here in that order too.)
    let mut dll_module = vec![0xFFFFu16; dlls];
    let mut made = 0usize;
    for &d in &order {
        dll_module[d] = match piece(d, 0).and_then(|f| module_of[f]) {
            Some(m) => m,
            None => {
                made += 1;
                crate::n16(objects + made - 1)
            }
        };
    }
    // (The `Import:` modules: each library's, in the libraries' order, its
    // imports from its last member to its first, a DLL's (its name in any
    // case) together where its first is. Each one's imports, delay-loaded
    // or not, in the image or not.)
    let library_places: turbonop_hash::Map<u32, usize> = r
        .library_order
        .iter()
        .enumerate()
        .map(|(place, &library)| (library, place))
        .collect();
    let place_of = |f: &u32| {
        let file = &r.files[*f as usize];
        let place = file.library.and_then(|x| library_places.get(&x).copied());
        (
            place.unwrap_or(usize::MAX),
            file.library,
            std::cmp::Reverse(file.member),
            *f,
        )
    };
    let dll_of = |f: u32| match &r.files[f as usize].kind {
        FileKind::Import { import, .. } => import.dll,
        FileKind::Object { .. } => b"",
    };
    let mut imports: Vec<u32> = (0..crate::n32(r.files.len()))
        .filter(|&f| matches!(r.files[f as usize].kind, FileKind::Import { .. }))
        .collect();
    imports.sort_unstable_by_key(place_of);
    let mut import_groups: Vec<Vec<u32>> = Vec::with_capacity(dlls);
    let mut import_group: turbonop_hash::Map<u32, usize> = turbonop_hash::Map::default();
    let mut group_of: turbonop_hash::Map<(Option<u32>, Vec<u8>), usize> =
        turbonop_hash::Map::default();
    for f in imports {
        let library = r.files[f as usize].library;
        let g = *group_of
            .entry((library, dll_of(f).to_ascii_lowercase()))
            .or_insert_with(|| {
                import_groups.push(Vec::new());
                import_groups.len() - 1
            });
        import_groups[g].push(f);
        import_group.insert(f, g);
    }
    let linker_module = objects + made + import_groups.len();
    // (A thunk that is no DLL's: `* Linker *`'s.)
    let import_module = |f: u32| {
        crate::n16(
            import_group
                .get(&f)
                .map_or(linker_module, |&g| objects + made + g),
        )
    };
    // The CodeView CPU (CV_CFL_*), not the image's machine.
    let cpu: u16 = match r.config.machine.unwrap_or(crate::config::Machine::X64) {
        crate::config::Machine::X86 => 0x03,
        crate::config::Machine::X64 => 0xD0,
        crate::config::Machine::Arm64 => 0xF6,
    };
    let compile3 = |link: &mut ModuleStream| compile3(link, cpu);
    let library_path = |f: &u32| {
        let n = &r.files[*f as usize].name;
        let library = crate::diagnostic::library_and_member(n).map_or(n.as_str(), |(l, _)| l);
        full_path(library).into_bytes()
    };
    let mut import_modules = Vec::with_capacity(made + import_groups.len());
    for &d in &order {
        let dll = &l.dlls[d];
        if piece(d, 0).and_then(|f| module_of[f]).is_some() {
            continue;
        }
        let lib = dll.imports.first().map(library_path).unwrap_or_default();
        let mut s = ModuleStream::default();
        objname(&mut s, dll.name);
        compile3(&mut s);
        let info = ModuleInfo {
            name: dll.name.to_vec(),
            obj: lib,
            sym_bytes: s.sym_bytes(),
            first: Contrib::NONE,
            ..ModuleInfo::default()
        };
        import_modules.push((info, Some(s.finish())));
    }
    let import_module_of = |g: usize| {
        let imports = &import_groups[g];
        let lib = imports.first().map(library_path).unwrap_or_default();
        let module = crate::n16(objects + made + g);
        let mut s = ModuleStream::default();
        let mut first_thunk = None;
        for f in imports {
            let FileKind::Import { import, .. } = &r.files[*f as usize].kind else {
                continue;
            };
            import_symbols(&mut s, cpu, import.dll);
            let mut thunk = |c: Option<&u32>, name: &[u8]| {
                let Some(&c) = c else { return };
                let chunk = &l.chunks[c as usize];
                let place = image.section_offset(chunk.rva);
                first_thunk.get_or_insert((usize::from(module), place));
                let size = u16::try_from(chunk.size).unwrap_or(0);
                thunk_symbols(&mut s, place, size, name, module);
            };
            let name = thunk_name(import.symbol, cpu == 0x03);
            let own = l.thunk_chunks.get(f);
            // (A delay-loaded one's: its way to its DLL's tail merge too,
            // and that, if it's the DLL's first. x86's in another order.)
            let mut firsts = l.delay_first_loaded.iter();
            let tail_of = firsts.position(|first| first == f);
            let tail = tail_of.and_then(|d| l.delay_code.get(&ChunkKind::TailMerge(crate::n32(d))));
            let load = l.delay_code.get(&ChunkKind::DelayThunk(*f));
            if load.is_none() && tail.is_none() {
                thunk(own, &name);
                continue;
            }
            let load_name = [b"__imp_load_", &name[..]].concat();
            let tail_name = crate::layout::tail_merge_name(import.dll);
            if cpu == 0x03 {
                thunk(load, &load_name);
                thunk(own, &name);
                thunk(tail, &tail_name);
            } else {
                thunk(own, &name);
                thunk(tail, &tail_name);
                thunk(load, &load_name);
            }
        }
        let mut name = b"Import:".to_vec();
        name.extend_from_slice(imports.first().map_or(b"", |&f| dll_of(f)));
        let info = ModuleInfo {
            name,
            obj: lib,
            sym_bytes: s.sym_bytes(),
            first: Contrib::NONE,
            ..ModuleInfo::default()
        };
        let stream = (!s.is_empty()).then(|| s.finish());
        let mut info = info;
        if stream.is_none() {
            info.sym_bytes = 0;
        }
        ((info, stream), first_thunk)
    };
    // (Each `Import:` module's first thunk's section and offset, by the
    // module: where its first contribution is.)
    let mut first_thunks: Vec<(usize, (u16, u32))> = Vec::new();
    for (module, first_thunk) in turbonop_par::map_range(import_groups.len(), 1, import_module_of) {
        import_modules.push(module);
        first_thunks.extend(first_thunk);
    }
    modules.extend(
        import_modules
            .into_iter()
            .map(|(info, s)| (info, s.map(StreamBytes::from))),
    );

    lap("  names: DLL modules");
    // 6. Section contributions, by section and offset; each module's
    // first. The import tables' pieces as link.exe lists them, each its
    // module's: an import's lookup and address entries, hint/name and
    // thunk (`Import:`'s); a DLL's directory entry, name, and tables'
    // terminators (its descriptor and null thunk objects'); the null
    // directory entry (the null import descriptor's).
    // (A piece of an import library object's: that section's
    // characteristics, or as it has them.)
    let object_section = |f: Option<usize>, name: &[u8]| {
        f.and_then(|f| match &r.files[f].kind {
            FileKind::Object { object, .. } => {
                object.sections.iter().find(|s| s.name(object) == name)
            }
            FileKind::Import { .. } => None,
        })
    };
    let object_chars = |f: Option<usize>, name: &[u8], or: u32| {
        object_section(f, name).map_or(or, |s| s.characteristics)
    };
    // (A table of pointers': initialized data, read and written, aligned to
    // one.)
    let pointers = if l.pointer == 8 {
        0xC040_0040
    } else {
        0xC030_0040
    };
    let module_or = |f: Option<usize>, or: u16| f.and_then(|f| module_of[f]).unwrap_or(or);
    // (A delay-loaded DLL's pieces: its first import loaded's module's.)
    let delay_module = |d: u32| {
        l.delay_first_loaded
            .get(d as usize)
            .map_or(crate::n16(linker_module), |&f| import_module(f))
    };
    // (Not the base relocations, nor the function table's, which the linker
    // sorts, nor the room after the delay-loaded DLLs' bound tables:
    // link.exe lists none of them.)
    let is_contribution = |chunk: &crate::layout::Chunk| match chunk.kind {
        ChunkKind::BaseRelocations | ChunkKind::DelayBoundRoom => false,
        ChunkKind::TailMergeFunction(_) => incremental,
        ChunkKind::Input(f, s) => match &r.files[f as usize].kind {
            FileKind::Object { object, .. } => {
                l.pointer == 4
                    || incremental
                    || !object.sections[s as usize]
                        .name(object)
                        .starts_with(b".pdata")
            }
            FileKind::Import { .. } => false,
        },
        _ => true,
    };
    // (Each chunk's pieces: offset in the chunk, size, module,
    // characteristics. Made on every core, by stretches of the chunks in
    // order, each chunk's section with it.)
    let order: Vec<(u16, u32)> = l
        .sections
        .iter()
        .enumerate()
        .flat_map(|(i, sec)| {
            let section = u16::try_from(i + 1).unwrap_or(u16::MAX);
            sec.chunks.iter().map(move |&c| (section, c))
        })
        .collect();
    const STRETCH: usize = 1 << 15;
    // (Each stretch's contributions, and their input sections.)
    type Made = (Vec<Contrib>, Vec<(u32, u32)>);
    let made: Vec<Made> = turbonop_par::map_range(order.len().div_ceil(STRETCH), 1, |k| {
        let mut contribs = Vec::new();
        // (Each input section's, for its contents' CRC: worked out
        // below, on every core.)
        let mut inputs: Vec<(u32, u32)> = Vec::new();
        let mut pieces: Vec<(u32, u32, u16, u32)> = Vec::new();
        for &(section, c) in &order[k * STRETCH..((k + 1) * STRETCH).min(order.len())] {
            let sec = &l.sections[usize::from(section) - 1];
            let chunk = &l.chunks[c as usize];
            if chunk.size == 0 || !is_contribution(chunk) {
                continue;
            }
            pieces.clear();
            let mut made_pieces = || match chunk.kind {
                ChunkKind::Input(f, s) => {
                    let FileKind::Object { object, .. } = &r.files[f as usize].kind else {
                        return;
                    };
                    pieces.push((
                        0,
                        chunk.size,
                        module_of_section(f, s).unwrap_or(0xFFFF),
                        aligned(object.sections[s as usize].characteristics, chunk.align),
                    ));
                }
                // (The export directory, as link.exe has it: no alignment.)
                ChunkKind::Exports => pieces.push((
                    0,
                    chunk.size,
                    export_module.unwrap_or(crate::n16(linker_module)),
                    sec.characteristics,
                )),
                // (A common: a COMDAT of uninitialized data.)
                ChunkKind::Common(_) => pieces.push((
                    0,
                    chunk.size,
                    crate::n16(linker_module),
                    aligned(
                        scn::CNT_UNINITIALIZED_DATA
                            | scn::LNK_COMDAT
                            | scn::MEM_READ
                            | scn::MEM_WRITE,
                        chunk.align,
                    ),
                )),
                ChunkKind::Thunk(f) => {
                    pieces.push((
                        0,
                        chunk.size,
                        import_module(f),
                        aligned(THUNK_CHARACTERISTICS, chunk.align),
                    ));
                }
                // (Its entries and their terminator, not the null slots the
                // incremental layout leaves after them for the imports a
                // patch adds.)
                ChunkKind::ImportLookup(d) | ChunkKind::ImportAddresses(d) => {
                    let d = d as usize;
                    let imports = l.dlls.get(d).map_or(&[][..], |dll| &dll.imports);
                    let count = imports.len();
                    for (k, &f) in imports.iter().enumerate() {
                        pieces.push((
                            l.pointer * crate::n32(k),
                            l.pointer,
                            import_module(f),
                            pointers | 0x1000,
                        ));
                    }
                    let thunk = piece(d, 1);
                    let name: &[u8] = if matches!(chunk.kind, ChunkKind::ImportLookup(_)) {
                        b".idata$4"
                    } else {
                        b".idata$5"
                    };
                    pieces.push((
                        l.pointer * crate::n32(count),
                        l.pointer,
                        module_or(thunk, dll_module.get(d).copied().unwrap_or(0xFFFF)),
                        object_chars(thunk, name, pointers),
                    ));
                }
                ChunkKind::ImportDirectory => {
                    for (slot, &d) in l.directory_order.iter().enumerate() {
                        let d = d as usize;
                        pieces.push((
                            crate::n32(20 * slot),
                            20,
                            dll_module[d],
                            object_chars(piece(d, 0), b".idata$2", 0xC030_0040),
                        ));
                    }
                }
                ChunkKind::NullImportDescriptor => pieces.push((
                    0,
                    20,
                    module_or(null_descriptor, crate::n16(linker_module)),
                    object_chars(null_descriptor, b".idata$3", 0xC030_0040),
                )),
                ChunkKind::ImportNames => {
                    for (d, dll) in l.dlls.iter().enumerate() {
                        for &f in &dll.imports {
                            let FileKind::Import { import, .. } = &r.files[f as usize].kind else {
                                continue;
                            };
                            if let (Some(&at), Some(n)) =
                                (l.name_offsets.get(&f), import.import_name())
                            {
                                let size = crate::n32((2 + n.len() + 1 + 1) & !1);
                                pieces.push((
                                    at,
                                    size,
                                    import_module(f),
                                    IMPORT_NAME_CHARACTERISTICS,
                                ));
                            }
                        }
                        if let Some(&at) = l.dll_name_offsets.get(d) {
                            // (As its object has it: lib.exe's is padded to an
                            // even size, rustc's isn't.)
                            let padded = crate::n32((dll.name.len() + 1 + 1) & !1);
                            let name = object_section(piece(d, 0), b".idata$6");
                            pieces.push((
                                at,
                                name.map_or(padded, |s| s.size.min(padded)),
                                dll_module[d],
                                object_chars(piece(d, 0), b".idata$6", 0xC020_0040),
                            ));
                        }
                    }
                    pieces.sort_unstable_by_key(|p| p.0);
                }
                ChunkKind::DelayThunk(f) => {
                    let characteristics = aligned(THUNK_CHARACTERISTICS, chunk.align);
                    pieces.push((0, chunk.size, import_module(f), characteristics));
                }
                ChunkKind::TailMerge(d) => {
                    let characteristics = aligned(THUNK_CHARACTERISTICS, chunk.align);
                    pieces.push((0, chunk.size, delay_module(d), characteristics));
                }
                ChunkKind::DelayDllName(d) => {
                    pieces.push((0, chunk.size, delay_module(d), DELAY_NAME_CHARACTERISTICS));
                }
                ChunkKind::TailMergeUnwind(d) => {
                    let characteristics = aligned(DELAY_NAME_CHARACTERISTICS, 4);
                    pieces.push((0, chunk.size, delay_module(d), characteristics));
                }
                ChunkKind::DelayHandle(d) => pieces.push((
                    0,
                    chunk.size,
                    delay_module(d),
                    aligned(
                        scn::CNT_UNINITIALIZED_DATA
                            | scn::LNK_COMDAT
                            | scn::MEM_READ
                            | scn::MEM_WRITE,
                        chunk.align,
                    ),
                )),
                ChunkKind::DelayDirectory => {
                    for d in 0..crate::n32(l.delay_dlls.len()) {
                        let characteristics = aligned(pointers, 4) | scn::LNK_COMDAT;
                        pieces.push((32 * d, 32, delay_module(d), characteristics));
                    }
                }
                ChunkKind::DelayNullDescriptor => {
                    pieces.push((0, chunk.size, delay_module(0), aligned(pointers, 4)));
                }
                // (Its entries, then their terminator.)
                ChunkKind::DelayNames(d)
                | ChunkKind::DelayUnload(d)
                | ChunkKind::DelayAddresses(d) => {
                    let imports = l.delay_tables.get(d as usize).map_or(&[][..], |t| t);
                    let entries = imports.iter().map(|&f| (import_module(f), scn::LNK_COMDAT));
                    let entries = entries.chain([(delay_module(d), 0)]);
                    for (k, (module, comdat)) in entries.enumerate() {
                        let at = l.pointer * crate::n32(k);
                        pieces.push((at, l.pointer, module, pointers | comdat));
                    }
                }
                // (The bound table's entries stay as they loaded, its null
                // entry right after the first of them.)
                ChunkKind::DelayBound(d) => {
                    let dll = l.delay_dlls.get(d as usize);
                    let imports = dll.map_or(&[][..], |dll| &dll.imports);
                    let mark = l.delay_bound_mark.get(d as usize).copied().unwrap_or(1);
                    let (before, after) = imports.split_at(imports.len().min(mark as usize));
                    let entry = |&f: &u32| (import_module(f), scn::LNK_COMDAT);
                    let entries = before.iter().map(entry);
                    let entries = entries.chain([(delay_module(d), 0)]);
                    let entries = entries.chain(after.iter().map(entry));
                    for (k, (module, comdat)) in entries.enumerate() {
                        let at = l.pointer * crate::n32(k);
                        pieces.push((at, l.pointer, module, pointers | comdat));
                    }
                }
                ChunkKind::DelayHintNames => {
                    for &f in l.delay_dlls.iter().flat_map(|dll| &dll.imports) {
                        let FileKind::Import { import, .. } = &r.files[f as usize].kind else {
                            continue;
                        };
                        if let (Some(&at), Some(n)) =
                            (l.delay_name_offsets.get(&f), import.import_name())
                        {
                            let size = crate::n32((2 + n.len() + 1 + 1) & !1);
                            pieces.push((at, size, import_module(f), IMPORT_NAME_CHARACTERISTICS));
                        }
                    }
                    pieces.sort_unstable_by_key(|p| p.0);
                }
                _ => pieces.push((
                    0,
                    chunk.size,
                    crate::n16(linker_module),
                    aligned(sec.characteristics, chunk.align),
                )),
            };
            made_pieces();
            for &(at, size, module, characteristics) in &pieces {
                inputs.push(match chunk.kind {
                    ChunkKind::Input(f, s) => (f, s),
                    _ => (u32::MAX, 0),
                });
                contribs.push(Contrib {
                    section,
                    offset: chunk.rva - sec.rva + at,
                    size,
                    characteristics,
                    module,
                    data_crc: 0,
                    reloc_crc: 0,
                });
            }
        }
        (contribs, inputs)
    });
    let mut contribs = Vec::with_capacity(made.iter().map(|m| m.0.len()).sum());
    let mut inputs: Vec<(u32, u32)> = Vec::with_capacity(contribs.capacity());
    for (c, i) in made {
        contribs.extend(c);
        inputs.extend(i);
    }
    for (c, crc) in contribs.iter_mut().zip(data_crcs(r, &inputs)) {
        c.data_crc = crc;
    }
    for (module, place) in first_thunks {
        let at = contribs.partition_point(|c| (c.section, c.offset) < place);
        if let Some((info, _)) = modules.get_mut(module)
            && let Some(c) = contribs.get(at)
            && usize::from(c.module) == module
        {
            info.first = *c;
        }
    }
    // (Of the others, the first of their code's: see
    // [`first_contribution`].)
    for c in &contribs {
        if c.characteristics & scn::CNT_CODE != 0
            && let Some((info, _)) = modules.get_mut(usize::from(c.module))
            && info.first.section == Contrib::NONE.section
        {
            info.first = *c;
        }
    }

    lap("  names: contributions");
    // 7. `* Linker *`: the sections, and their COFF groups, as the image's
    // own list has them.
    let mut linker = ModuleStream::default();
    {
        objname(&mut linker, b"* Linker *");
        compile3(&mut linker);
        let cwd = std::env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let exe = std::env::current_exe()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        linker.add_record(
            0x113D, // S_ENVBLOCK
            &environment_block(
                &[
                    ("cwd", &cwd),
                    ("exe", &exe),
                    ("pdb", &pdb_path.to_string_lossy()),
                ],
                &options_given(&r.config.words),
            ),
        );
        let groups = image.coff_groups_and_empty();
        for (i, sec) in l.sections.iter().enumerate() {
            let seg = u16::try_from(i + 1).unwrap_or(u16::MAX);
            linker.add_record(0x1136, &section_record(seg, sec));
            for &(start, size, name) in &groups {
                if start < sec.rva || start >= sec.rva + sec.virtual_size {
                    continue;
                }
                let offset = start - sec.rva;
                // (Its characteristics: its first contribution's.)
                let first = contribs
                    .get(contribs.partition_point(|c| (c.section, c.offset) < (seg, offset)))
                    .filter(|c| c.section == seg && c.offset < offset + size);
                let characteristics =
                    first.map_or(sec.characteristics, |c| c.characteristics) & scn::OUTPUT_MASK;
                let mut b = Vec::new();
                b.extend_from_slice(&size.to_le_bytes());
                b.extend_from_slice(&characteristics.to_le_bytes());
                b.extend_from_slice(&offset.to_le_bytes());
                b.extend_from_slice(&seg.to_le_bytes());
                b.extend_from_slice(name);
                b.push(0);
                linker.add_record(0x1137, &b); // S_COFFGROUP
            }
        }
    }
    // The `/NATVIS` and `/SOURCELINK` files: `* Linker *`'s source files,
    // and the PDB's named streams.
    let crate::pdb_sources::Added {
        files: linker_files,
        streams: named_streams,
    } = crate::pdb_sources::add(&pdb_sources, &mut linker, &mut names, image.time_stamp());
    let mut ec_names = StringTable::default();
    let pdb_abs = std::path::absolute(pdb_path).unwrap_or_else(|_| pdb_path.to_path_buf());
    let linker_info = ModuleInfo {
        name: b"* Linker *".to_vec(),
        obj: Vec::new(),
        sym_bytes: linker.sym_bytes(),
        c13_bytes: linker.c13_bytes(),
        files: linker_files.into(),
        first: first_contribution(&contribs, linker_module),
        pdb_path_ni: ec_names.insert(pdb_abs.to_string_lossy().as_bytes()),
        ..ModuleInfo::default()
    };
    modules.push((linker_info, Some(linker.finish().into())));

    lap("names, DLL modules, contributions, linker module");

    // 8. The section headers, as the image's.
    let mut headers = Vec::with_capacity(40 * l.sections.len());
    let mut sections = Vec::with_capacity(l.sections.len());
    for (i, s) in l.sections.iter().enumerate() {
        let mut name = [0u8; 8];
        let k = s.name.len().min(8);
        name[..k].copy_from_slice(&s.name[..k]);
        headers.extend_from_slice(&name);
        let header_size = l.header_virtual_size(i);
        for v in [header_size, s.rva, s.raw_size, s.file_offset, 0, 0] {
            headers.extend_from_slice(&v.to_le_bytes());
        }
        headers.extend_from_slice(&[0; 4]);
        headers.extend_from_slice(&s.characteristics.to_le_bytes());
        // (The section map's: as the header gives it.)
        sections.push((s.characteristics, header_size));
    }

    // The globals and publics: as changes to the last PDB's, if its GSI
    // state is at hand; else made afresh (and their state worked out from
    // where they land, below).
    let (gsi_update, gsi_state, publics, globals) = match (last_gsi, &last_pdb) {
        (Some(st), Some(old)) => {
            lap("publics");
            let (u, st) = update_gsi(
                st,
                Some(PublicsChange::Whole(publics)),
                &|| unreachable!("all the publics are given"),
                &globals,
                &gsi_modules,
                old,
                false,
            )
            .map_err(not_made)?;
            lap("the GSI updated");
            (Some(u), Some(st), Vec::new(), Vec::new())
        }
        _ => (None, None, publics, globals),
    };
    // (`/DEBUGTYPE`'s copies of the image's tables: its relocations, its
    // function table and unwind information.)
    let mut debug_streams = Vec::new();
    if !fpo.is_empty() {
        debug_streams.push((debug_stream::FPO, fpo.concat()));
    }
    if r.config.debug_fixup {
        debug_streams.push((debug_stream::FIXUP, image.fixups()));
    }
    if r.config.debug_pdata {
        let (pdata, xdata) = image.debug_pdata();
        debug_streams.push((debug_stream::XDATA, xdata));
        debug_streams.push((debug_stream::PDATA, pdata));
    }
    // (`/PDBINJECT:MAPFILE`: the map, as `/MAP` writes it, compressed.)
    // (After those of `/NATVIS` and `/SOURCELINK`.)
    let mut named_streams = named_streams;
    if r.config.pdb_inject_map {
        let path = crate::link::output_path(&r.config).unwrap_or_default();
        let text = image.map_stamped(image.time_stamp(), &path);
        named_streams.push(("/CompressedMapFile".to_owned(), compressed_map(&text)));
    }
    lap("the debug streams");
    let (gsi_built, globals) = match gsi_thread {
        Some(t) => {
            let (built, globals) = t.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
            (Some(built), globals)
        }
        None => (None, globals),
    };
    lap("waited for the GSI");
    // A PDB written whole over one already there is that one's next age,
    // as link.exe writes it: its age and one, and its GUID (but with
    // /Brepro, whose hash gives the GUID).
    let previous = if last_pdb.is_none() {
        previous_identity(pdb_path)
    } else {
        None
    };
    sort_frames(&mut new_fpo);
    let input = Input {
        machine: r
            .config
            .machine
            .unwrap_or(crate::config::Machine::X64)
            .coff()
            .0,
        age: previous.map_or(1, |(_, age)| age.saturating_add(1)),
        signature: image.time_stamp(),
        stripped: false,
        merged,
        modules,
        contribs,
        sections,
        section_headers: headers,
        publics,
        gsi_built,
        globals,
        names,
        ec_names,
        new_fpo,
        debug_streams,
        named_streams,
        gsi_update,
        file_info: None,
        ahead,
    };
    lap("publics, headers");
    let written = match &last_pdb {
        Some(old) => {
            PdbOut::Updated(turbonop_pdb_write::update(old, input, &kept).map_err(|e| {
                // (It may not fit: the next link writes one afresh,
                // not this one's update again.)
                if let Some(i) = ilk {
                    let _ = i.begin();
                }
                not_made(e)
            })?)
        }
        None => {
            let mut whole = turbonop_pdb_write::write(input, r.config.pdb_page_size)
                .map_err(|e| not_made(e.0))?;
            if !r.config.repro
                && let Some((guid, _)) = previous
            {
                whole.set_guid(guid);
            }
            PdbOut::Whole(Box::new(whole))
        }
    };
    let last = match &written {
        PdbOut::Updated(_) => last_key.map(|k| (k, merged_known)),
        PdbOut::Whole(_) => None,
    };
    // (The GSI's state for the next link: the update's, or where a whole
    // write put the records.)
    let gsi_state = match (&written, gsi_state, publics_hash) {
        (_, Some(st), _) => Some(st),
        (PdbOut::Whole(w), None, Some(h)) => {
            let (offsets, publics_bytes) = w.global_offsets();
            Some(gsi_state_of(
                offsets,
                publics_bytes,
                w.globals(),
                &gsi_modules,
                h,
            ))
        }
        (PdbOut::Updated(u), None, Some(h)) => u
            .gsi
            .as_ref()
            .map(|g| gsi_state_of(&g.offsets, g.publics_bytes, &g.globals, &gsi_modules, h)),
        _ => None,
    };
    // (The kept globals given up here, at once with the image's writing,
    // unless the side file is to be written whole, with them.)
    let kept_globals = last_globals.filter(|k| {
        !ilk.is_some_and(|i| {
            crate::incremental::globals_append_fits(
                &i.side(kind::GLOBALS),
                &module_globals,
                Some(k),
            )
        })
    });
    drop(last_parsed);
    drop(last_pdb);
    lap("streams and MSF");

    Ok(BuiltPdb {
        written,
        file,
        warnings,
        hashes: record_hashes,
        module_globals,
        last,
        kept_globals,
        gsi: gsi_state,
        gsi_changes: None,
        servers: Vec::new(),
    })
}

/// How a relink's publics change from the last PDB's.
enum PublicsChange {
    /// What moved and what was added alone (see
    /// [`turbonop_pdb_write::gsi::publics_changed`]): each moved symbol's
    /// name, section and offset (a public's or not), and the publics added.
    Delta {
        moved: Vec<(Vec<u8>, u16, u32)>,
        added: Vec<Public>,
    },
    /// All of them (see [`publics_moved`]).
    Whole(Vec<Public>),
}

/// The symbols in `moved` (by name: each one's RVA) at their sections and
/// offsets (by `headers`, the image's section headers), those `added`
/// (with their flags) as publics: a relink's change to the publics, when
/// none were removed.
fn publics_delta(
    headers: &[u8],
    moved: &turbonop_hash::Map<Vec<u8>, u32>,
    added: &turbonop_hash::Map<Vec<u8>, u32>,
) -> Result<PublicsChange, String> {
    let mut m = Vec::new();
    let mut a = Vec::new();
    // (Names added that are no public's: known by their addresses alone.)
    let mut unlisted = 0usize;
    for (name, &rva) in moved {
        let (segment, offset) = place_in(headers, rva)?;
        match added.get(name) {
            Some(_) if is_override(name) => unlisted += 1,
            Some(_) if name.len() > LONG_NAME => {
                return Err("an added public with a very long name".to_owned());
            }
            Some(&flags) => a.push(Public {
                name: name.clone().into(),
                flags,
                segment,
                offset,
            }),
            None => m.push((name.clone(), segment, offset)),
        }
    }
    if a.len() + unlisted != added.len() {
        return Err("an added public without an address".to_owned());
    }
    Ok(PublicsChange::Delta { moved: m, added: a })
}

/// The section (1-based) and offset of `rva`, by `headers` (the image's
/// section headers).
fn place_in(headers: &[u8], rva: u32) -> Result<(u16, u32), String> {
    headers
        .as_chunks::<40>()
        .0
        .iter()
        .enumerate()
        .find_map(|(i, h)| {
            let at = u32::from_le_bytes(h[12..16].try_into().expect("4"));
            let size = u32::from_le_bytes(h[8..12].try_into().expect("4"));
            (rva >= at && rva < at + size.max(1)).then(|| (crate::n16(i + 1), rva - at))
        })
        .ok_or_else(|| "a moved public outside every section".to_owned())
}

/// The last PDB's (`last`'s) publics, those named in `moved` at their new
/// addresses (RVAs; their sections by `headers`, the image's section
/// headers); and those `added` names (with their flags), at theirs; but
/// those whose names' identities are `removed`.
fn publics_moved(
    last: &turbonop_pdb::Pdb<'_>,
    headers: &[u8],
    moved: &turbonop_hash::Map<Vec<u8>, u32>,
    added: &turbonop_hash::Map<Vec<u8>, u32>,
    removed: &turbonop_hash::Set<crate::incremental::Id>,
) -> Result<Vec<Public>, String> {
    use turbonop_codeview::symbols::Symbol;
    let publics = last.publics().map_err(|e| e.to_string())?;
    let records = last.symbol_records();
    let sections: Vec<(u32, u32)> = headers
        .as_chunks::<40>()
        .0
        .iter()
        .map(|h| {
            (
                u32::from_le_bytes(h[12..16].try_into().expect("4")),
                u32::from_le_bytes(h[8..12].try_into().expect("4")),
            )
        })
        .collect();
    let place_of = |rva: u32| -> Result<(u16, u32), String> {
        let i = sections
            .iter()
            .position(|&(at, size)| rva >= at && rva < at + size.max(1))
            .ok_or("a moved public outside every section")?;
        Ok((crate::n16(i + 1), rva - sections[i].0))
    };
    let mut out = Vec::with_capacity(publics.address_map().len() + added.len());
    for (name, &flags) in added.iter().filter(|(name, _)| !is_override(name)) {
        let rva = *moved
            .get(name)
            .ok_or("an added public without an address")?;
        let (segment, offset) = place_of(rva)?;
        if name.len() > LONG_NAME {
            return Err("an added public with a very long name".to_owned());
        }
        out.push(Public {
            name: name.clone().into(),
            flags,
            segment,
            offset,
        });
    }
    for off in publics.address_map() {
        let parsed = turbonop_pdb::gsi::symbol_at(records, off.get()).and_then(|r| r.parse().ok());
        let Some(Symbol::Public {
            flags,
            offset,
            segment,
            name,
        }) = parsed
        else {
            return Err("a public of the last PDB not read".to_owned());
        };
        if !removed.is_empty() && removed.contains(&crate::incremental::stable_id(&[name])) {
            continue;
        }
        let (segment, offset) = match moved.get(name) {
            Some(&rva) => place_of(rva)?,
            None => (segment, offset),
        };
        out.push(Public {
            name: name.to_vec().into(),
            flags,
            segment,
            offset,
        });
    }
    Ok(out)
}

/// A module's globals for the GSI: its key, its number, and where its
/// globals are: `None`, where they are in the last PDB; else the buffer of
/// the link's globals that holds them, if any.
type GsiModule = (Vec<u8>, u16, Option<Option<usize>>);

/// The globals and publics as changes to the last PDB's (`old`, whose GSI
/// state is `st`; see [`turbonop_pdb_write::GsiUpdate`]), and the state
/// after them. `modules` are this link's (see [`GsiModule`]); `globals`
/// their buffers.
fn update_gsi(
    mut st: crate::incremental::GsiState,
    publics: Option<PublicsChange>,
    whole: &dyn Fn() -> Result<Vec<Public>, String>,
    globals: &[Vec<u8>],
    modules: &[GsiModule],
    old: &[u8],
    timing: bool,
) -> Result<(turbonop_pdb_write::GsiUpdate, crate::incremental::GsiState), String> {
    use crate::incremental::{ModuleGsi, SharedRecord};
    use turbonop_pdb_write::gsi;
    let mut lap_at = std::time::Instant::now();
    let mut lap = |what: &str| {
        if timing {
            eprintln!(
                "pdb (patch):   GSI, {what}: {:.1} ms",
                lap_at.elapsed().as_secs_f64() * 1000.0
            );
        }
        lap_at = std::time::Instant::now();
    };
    const GLOBALS: u32 = 8;
    const RECORDS: u32 = 10;
    let msf = turbonop_pdb::Msf::parse(old).map_err(|e| e.to_string())?;
    if msf.stream_size(RECORDS) != Some(st.records_len) {
        return Err("the GSI state isn't the last PDB's".to_owned());
    }
    let base = st.records_len;
    let mut tail: Vec<u8> = Vec::new();
    // (Where each record added starts in `tail`.)
    let mut added: Vec<u32> = Vec::new();
    const PUBLICS: u32 = 9;
    let mut record_edits: Vec<(u32, Vec<u8>)> = Vec::new();
    // What changed alone, if that is all that is needed: those moved
    // rewritten in place, those added after the last records, each put in
    // its place in the stream (else, all of them, below).
    let mut publics = publics;
    let mut changed_stream = None;
    if let Some(PublicsChange::Delta { moved, added }) = &publics {
        let old_records = msf.stream(RECORDS).map_err(|e| e.to_string())?;
        let old_stream = msf.stream(PUBLICS).map_err(|e| e.to_string())?;
        let moved: Vec<(&[u8], u16, u32)> = moved
            .iter()
            .map(|(n, s, o)| (n.as_slice(), *s, *o))
            .collect();
        let changed = gsi::publics_changed(
            &old_stream,
            &old_records,
            base,
            &moved,
            added,
            u64::from(st.publics_bytes),
        );
        lap(&format!(
            "the publics changed ({} moved, {} added){}",
            changed.as_ref().map_or(0, |c| c.moved.len()),
            added.len(),
            if changed.is_some() {
                ""
            } else {
                ": made afresh"
            }
        ));
        if let Some(c) = changed {
            use crate::incremental::public_id;
            let mut hash = st.publics;
            for (was, now) in &c.moved {
                hash = hash
                    .wrapping_sub(public_id(was))
                    .wrapping_add(public_id(now));
            }
            for p in added {
                hash = hash.wrapping_add(public_id(p));
            }
            let r = c.reused;
            st.live = st.live - u64::from(st.publics_bytes) + r.bytes;
            st.publics_bytes = u32::try_from(r.bytes).unwrap_or(u32::MAX);
            st.publics = hash;
            tail.extend_from_slice(&r.records);
            record_edits = r.edits;
            changed_stream = Some(r.stream);
            publics = None;
        } else {
            publics = Some(PublicsChange::Whole(whole()?));
        }
    }
    // The publics: kept if they are the last link's (`None`: known to be,
    // a patch's); else made again, after the last records.
    let publics = publics
        .map(|p| match p {
            PublicsChange::Whole(p) => p,
            PublicsChange::Delta { .. } => unreachable!("a delta is made above"),
        })
        .map(|p| {
            let h = crate::incremental::publics_hash(&p);
            (p, h)
        })
        .filter(|&(_, h)| h != st.publics);
    lap("the publics hashed");
    // (Their records the last PDB's where they still are, moved ones' in
    // place; only those added after the last records, so the GSI isn't
    // left mostly dead: a public moved shouldn't make it all again.)
    let publics_stream = if changed_stream.is_some() {
        changed_stream
    } else if let Some((publics, hash)) = publics {
        let old_records = msf.stream(RECORDS).map_err(|e| e.to_string())?;
        lap(&format!(
            "the records read ({} MB)",
            old_records.len() >> 20
        ));
        let old_publics = msf
            .stream(PUBLICS)
            .ok()
            .and_then(|s| gsi::publics_of(&s, &old_records));
        match old_publics {
            Some(old_publics) => {
                lap(&format!("the old publics read ({})", old_publics.len()));
                let r = gsi::publics_reused(publics, base, &old_publics);
                lap(&format!(
                    "the publics' records reused ({} edits)",
                    r.edits.len()
                ));
                st.live = st.live - u64::from(st.publics_bytes) + r.bytes;
                st.publics_bytes = u32::try_from(r.bytes).unwrap_or(u32::MAX);
                st.publics = hash;
                tail.extend_from_slice(&r.records);
                record_edits = r.edits;
                Some(r.stream)
            }
            None => {
                let (records, stream) = gsi::publics_at(publics, base);
                st.live = st.live - u64::from(st.publics_bytes) + records.len() as u64;
                st.publics_bytes = crate::n32(records.len());
                st.publics = hash;
                tail.extend_from_slice(&records);
                Some(stream)
            }
        }
    } else {
        None
    };
    // The changed modules' records first (a record kept once that a
    // changed module still has stays where it is), then the old ones
    // dropped.
    let mut olds: Vec<ModuleGsi> = Vec::new();
    for (key, m, place) in modules {
        let Some(buffer) = place else { continue };
        let mut mine = ModuleGsi {
            index: *m,
            ..ModuleGsi::default()
        };
        for rec in buffer.iter().flat_map(|&i| gsi::records(&globals[i])) {
            let at = base + crate::n32(tail.len());
            let len = crate::n32(rec.len());
            if gsi::deduplicated(rec) {
                let h = crate::incremental::stable_id(&[rec]);
                if let Some(e) = st.shared.get_mut(&h) {
                    e.count += 1;
                } else {
                    st.shared.insert(
                        h,
                        SharedRecord {
                            offset: at,
                            len,
                            count: 1,
                        },
                    );
                    tail.extend_from_slice(rec);
                    added.push(at - base);
                    st.live += u64::from(len);
                }
                mine.shared.push(h);
            } else {
                tail.extend_from_slice(rec);
                added.push(at - base);
                mine.own.push((at, len));
                st.live += u64::from(len);
            }
        }
        if let Some(old) = st.modules.insert(key.clone(), mine) {
            olds.push(old);
        }
    }
    lap("the publics, and the changed modules' records");
    let present: turbonop_hash::Set<&[u8]> = modules.iter().map(|m| m.0.as_slice()).collect();
    let gone: Vec<Vec<u8>> = st
        .modules
        .keys()
        .into_iter()
        .filter(|k| !present.contains(k.as_slice()))
        .collect();
    for k in gone {
        olds.extend(st.modules.remove(&k));
    }
    let mut removed: turbonop_hash::Set<u32> = turbonop_hash::Set::default();
    for old in olds {
        for (o, n) in old.own {
            removed.insert(o);
            st.live -= u64::from(n);
        }
        for h in old.shared {
            if let Some(e) = st.shared.get_mut(&h) {
                e.count -= 1;
                if e.count == 0 {
                    removed.insert(e.offset);
                    st.live -= u64::from(e.len);
                    st.shared.remove(&h);
                }
            }
        }
    }
    lap("the old modules' records dropped");
    // The globals' table: the last one's, the records dropped and added.
    let stream = msf.stream(GLOBALS).map_err(|e| e.to_string())?;
    let mut buckets =
        gsi::read_buckets(&stream).ok_or("the last PDB's globals table isn't one this reads")?;
    drop(stream);
    let whole = |data: &[u8]| -> usize {
        data.get(..2)
            .map_or(0, |l| 2 + usize::from(u16::from_le_bytes([l[0], l[1]])))
    };
    let names: Vec<(&[u8], u32)> = added
        .iter()
        .map(|&at| {
            let rec = &tail[at as usize..];
            (gsi::name_of(&rec[..whole(rec).min(rec.len())]), base + at)
        })
        .collect();
    let name_at = |o: u32| -> Option<Vec<u8>> {
        if o >= base {
            let rec = tail.get((o - base) as usize..)?;
            return Some(gsi::name_of(&rec[..whole(rec).min(rec.len())]).to_vec());
        }
        let head = msf.read(RECORDS, u64::from(o), 2).ok()?;
        let n = whole(&head);
        let rec = msf.read(RECORDS, u64::from(o), n as u64).ok()?;
        Some(gsi::name_of(&rec).to_vec())
    };
    gsi::update_buckets(&mut buckets, &removed, &names, &name_at);
    lap("the globals' table");
    st.records_len = base + crate::n32(tail.len());
    let globals_stream = gsi::hash_stream(&buckets);
    Ok((
        turbonop_pdb_write::GsiUpdate {
            records: tail,
            record_edits,
            globals: globals_stream,
            publics: publics_stream,
        },
        st,
    ))
}

/// The GSI state of globals and publics made afresh: where each module's
/// globals landed (`offsets`, each record's, in `buffers`' order), after
/// the publics' records (`publics_bytes` of them; their hash `publics`).
fn gsi_state_of(
    offsets: &[u32],
    publics_bytes: u32,
    buffers: &[Vec<u8>],
    modules: &[GsiModule],
    publics: crate::incremental::Id,
) -> crate::incremental::GsiState {
    use crate::incremental::{GsiState, ModuleGsi, SharedRecord};
    use turbonop_pdb_write::gsi;
    // (Each buffer's first record's place among the offsets.)
    let mut first = Vec::with_capacity(buffers.len());
    let mut n = 0usize;
    for b in buffers {
        first.push(n);
        n += gsi::records(b).count();
    }
    let mut st = GsiState {
        records_len: publics_bytes,
        live: u64::from(publics_bytes),
        publics,
        publics_bytes,
        ..GsiState::default()
    };
    let mut end = publics_bytes;
    for (key, m, place) in modules {
        let mut mine = ModuleGsi {
            index: *m,
            ..ModuleGsi::default()
        };
        if let Some(Some(b)) = place {
            for (k, rec) in gsi::records(&buffers[*b]).enumerate() {
                let at = offsets[first[*b] + k];
                let len = crate::n32(rec.len());
                end = end.max(at + len);
                if gsi::deduplicated(rec) {
                    let h = crate::incremental::stable_id(&[rec]);
                    st.shared.add_one(
                        h,
                        SharedRecord {
                            offset: at,
                            len,
                            count: 0,
                        },
                    );
                    mine.shared.push(h);
                } else {
                    mine.own.push((at, len));
                }
            }
        }
        st.modules.insert(key.clone(), mine);
    }
    st.live += st
        .modules
        .all()
        .iter()
        .flat_map(|m| &m.1.own)
        .map(|&(_, n)| u64::from(n))
        .sum::<u64>()
        + st.shared.lens().map(u64::from).sum::<u64>();
    st.records_len = end;
    st
}

/// An import thunk's section's characteristics, in its contribution: a
/// COMDAT of code, on a byte.
const THUNK_CHARACTERISTICS: u32 = 0x6010_1020;

/// An import's hint/name entry's: a COMDAT of data, on 2 bytes.
const IMPORT_NAME_CHARACTERISTICS: u32 = 0xC020_1040;

/// A delay-loaded DLL's name's characteristics in its contribution.
const DELAY_NAME_CHARACTERISTICS: u32 = 0x4000_1040;

/// `characteristics` with the alignment a piece was placed at: a guarded
/// function's is raised to 16.
fn aligned(characteristics: u32, align: u32) -> u32 {
    characteristics & !scn::ALIGN_MASK | (align.max(1).trailing_zeros() + 1) << 20
}

/// A patch relink's PDB: the last one updated for the changed objects
/// alone, from the last link's state (`patcher`) and PDB, without this
/// link's resolution or layout. `files`: the changed objects (the first
/// `changed` of them), then the objects that hold their precompiled
/// headers' types. Everything else is the last PDB's: its modules (their
/// streams kept), contributions (the changed modules' sizes now), section
/// headers, `/names` (appended to), publics.
#[allow(clippy::too_many_arguments)]
pub fn build_patch(
    files: &[&crate::resolve::File],
    changed: usize,
    patcher: &crate::patch::Patcher<'_>,
    pdb_path: &Path,
    machine: u16,
    time_stamp: u32,
    timing: bool,
    read_ahead: Option<(crate::incremental::PdbKey, crate::incremental::GsiState)>,
    ilk: &Arc<Ilk>,
    removed: Option<&str>,
    removed_member: Option<crate::incremental::Id>,
    pdb_maps: &[(String, PathBuf)],
    sources: &[crate::config::PdbSource],
) -> Result<BuiltPdb, String> {
    let mut lap_at = std::time::Instant::now();
    let mut lap = |what: &str| {
        if timing {
            eprintln!(
                "pdb (patch): {what}: {:.1} ms",
                lap_at.elapsed().as_secs_f64() * 1000.0
            );
        }
        lap_at = std::time::Instant::now();
    };
    use turbonop_pdb_write::dbi::Contrib;
    let TypeWork {
        types,
        prepared,
        mut warnings,
        last: last_pdb,
        servers,
        pch_users,
        pch_fixed,
        ..
    } = types_of(
        &files
            .iter()
            .enumerate()
            .map(|(f, file)| Unit::whole(f, file))
            .collect::<Vec<_>>(),
        timing,
        Some(pdb_path),
        &|_| (0..files.len()).map(|f| f >= changed).collect(),
        true,
        true,
        Some(ilk),
        &crate::warm::HeaderHashes::default(),
        &crate::repro::ServerLookup {
            maps: pdb_maps,
            reads: None,
            pdb: Some(pdb_path),
        },
    );
    let old = last_pdb.ok_or("the last PDB's types aren't known")?;
    let mut merged = prepared.finish_all();
    // (A full link says whose, and links it without its types.)
    if let Some(e) = merged.maps.iter().find_map(|m| m.error.as_ref()) {
        return Err(format!("a changed object's types: {e}"));
    }
    // (The precompiled headers' records' indices now, for the next patch:
    // kept if they're more than the last ones.)
    let mut pch_now: turbonop_hash::Map<crate::incremental::Id, Vec<u32>> = pch_fixed.clone();
    let mut pch_new = false;
    for &(s, key, count) in &pch_users {
        let Some(map) = merged.maps.get(s) else {
            continue;
        };
        // (Through `map`: a user of a header merged once has the header's
        // indices in its prefix.)
        let now: Vec<u32> = (0..crate::n32(count))
            .map(|i| map.map(0x1000 + i, false))
            .collect();
        let now = &now[..];
        let was = pch_now.entry(key).or_default();
        if now.len() > was.len() || now.iter().zip(was.iter()).any(|(a, b)| a != b) {
            *was = now.to_vec();
            pch_new = true;
        }
    }
    // (Each server's records' indices now: the next patch's, fixed.)
    let servers: Vec<(String, crate::incremental::ServerHashes)> = servers
        .into_iter()
        .map(|(s, path, mut sh)| {
            if let Some(m) = merged.maps.get(s) {
                sh.indices = [m.types.clone(), m.ids.clone()];
            }
            (path, sh)
        })
        .collect();
    lap("types merged");
    let record_hashes = merged.hashes.clone();
    let last_known = merged.known;
    let last = turbonop_pdb::Pdb::parse(&old).map_err(|e| e.to_string())?;
    // The `/NATVIS` and `/SOURCELINK` files' streams: the last PDB's, if the
    // files are as they were.
    let named_streams = crate::pdb_sources::kept(&last, sources)?;
    let last_key = crate::incremental::PdbKey {
        guid: last.info().guid(),
        age: last.info().age(),
    };
    // (Of the PDB updated in place: its GUID the same.)
    if pch_new {
        let entries: Vec<(crate::incremental::Id, &[u32])> =
            pch_now.iter().map(|(k, v)| (*k, v.as_slice())).collect();
        if let Err(e) = crate::incremental::save_pch_indices(
            &ilk.side(kind::PCH_INDICES),
            last_key.guid,
            &entries,
        ) {
            warnings.push(Diagnostic::warning(
                Code::PDB_NOT_FOUND,
                format!("the precompiled headers' indices: {e}"),
            ));
        }
    }
    let dbi = last.dbi().map_err(|e| e.to_string())?;
    // (Every object's frames, which a patch, with the changed objects' alone,
    // can't make again.)
    if [debug_stream::FPO, debug_stream::NEW_FPO]
        .into_iter()
        .any(|slot| dbi.debug_stream(slot).is_some())
    {
        return Err("the PDB has x86's frames".to_owned());
    }
    let msf = last.msf();
    let lookups = TypeLookups::new(&mut merged, Some(msf));
    let func_type = |id: u32| lookups.func_type(id);
    let none = IndexMap::default();
    // The last PDB's modules, by key.
    let by_key: turbonop_hash::Map<(Vec<u8>, Vec<u8>), usize> = dbi
        .modules()
        .iter()
        .enumerate()
        .map(|(i, m)| ((m.name.to_vec(), m.object_name.to_vec()), i))
        .collect();
    let module_keys = ModuleKeys::of(dbi.modules().iter().map(|m| (m.name, m.object_name)));
    // (The object the patch removed: its module left out, those after it
    // one lower.)
    // (A library member's: the module whose name, library and place among
    // that library's members of its name give its key.)
    let member_module = || -> Option<usize> {
        let key = removed_member?;
        let mut seen: turbonop_hash::Map<(Vec<u8>, Vec<u8>), u32> = turbonop_hash::Map::default();
        for (i, m) in dbi.modules().iter().enumerate() {
            let count = seen
                .entry((m.name.to_vec(), m.object_name.to_vec()))
                .or_insert(0);
            let ordinal = *count;
            *count += 1;
            for (li, (lib, _)) in patcher.last.libraries.iter().enumerate() {
                if full_path(lib).as_bytes() != m.object_name {
                    continue;
                }
                let name = format!("{lib}({})", String::from_utf8_lossy(m.name));
                if crate::incremental::key_of(&name, Some(crate::n32(li)), Some(ordinal)) == key {
                    return Some(i);
                }
            }
        }
        None
    };
    let removed_module: Option<usize> = match removed {
        Some(path) => {
            let (name, obj) = module_key(path);
            by_key.get(&(name, obj)).copied()
        }
        None => member_module(),
    };
    if removed_member.is_some() && removed_module.is_none() {
        return Err("a library member removed, but its module not found".to_owned());
    }
    if removed_module
        .and_then(|i| dbi.modules().get(i))
        .is_some_and(|m| module_keys.is_repeated(m.name, m.object_name))
    {
        return Err("the removed object's name is another's too".to_owned());
    }
    // `/names`: the last PDB's strings first, at their offsets.
    let mut names = StringTable::default();
    if let Ok(old_names) = last.names() {
        let mut strings: Vec<(u32, &[u8])> = old_names.iter().collect();
        strings.sort_unstable_by_key(|s| s.0);
        for (_, s) in strings {
            names.insert(s);
        }
    }
    // Each changed module, built afresh: (its place among the last PDB's
    // modules, its info, its stream, its globals).
    let mut new_fpo = Vec::new();
    let mut unknown = Vec::new();
    type Fresh = (ModuleInfo, Option<Vec<u8>>, Vec<u8>);
    let mut fresh: turbonop_hash::Map<usize, Fresh> = turbonop_hash::Map::default();
    // (Each changed section's, by where it was: where it is, its size and
    // characteristics now.)
    // (And each one's contents' CRC: see `data_crcs`; an incremental link
    // folds nothing.)
    let mut sizes: turbonop_hash::Map<u32, (u32, u32, u32, u32)> = turbonop_hash::Map::default();
    // (Added sections' contributions: RVA, size, characteristics, module,
    // CRC.)
    let mut added_contribs: Vec<(u32, u32, u32, u16, u32)> = Vec::new();
    let mut added_modules = 0usize;
    // (A changed object that shares its module with another, as a full
    // link merges them: the module isn't made of it alone; a full link.)
    // (By name: an import library's member's, `x.lib(X.dll)`.)
    let mut changed_names: turbonop_hash::Map<&str, u32> = files[..changed]
        .iter()
        .filter(|f| matches!(f.kind, FileKind::Object { .. }))
        .map(|f| (f.name.as_str(), 0))
        .collect();
    for file in files {
        if let Some(c) = changed_names.get_mut(file.name.as_str())
            && matches!(file.kind, FileKind::Object { .. })
        {
            *c += 1;
        }
    }
    if changed_names.values().any(|&c| c > 1) {
        return Err("a changed object shares its module with another".to_owned());
    }
    for (f, file) in files.iter().enumerate().take(changed) {
        let FileKind::Object { object, .. } = &file.kind else {
            continue;
        };
        let (name, obj) = module_key(&file.name);
        // (Which of them is this object's isn't known.)
        if module_keys.is_repeated(&name, &obj) {
            return Err("a changed object's name is another's too".to_owned());
        }
        // (An object the patch added: a module after the last PDB's.)
        let i = match by_key.get(&(name.clone(), obj.clone())) {
            Some(&i) => i,
            None => {
                let i = dbi.modules().len() + added_modules;
                if i >= MOST_MODULES {
                    return Err("more modules than a PDB can have".to_owned());
                }
                added_modules += 1;
                i
            }
        };
        let m = crate::n16(i);
        let places = patcher.places(&file.name, object);
        let ids = crate::incremental::section_identities(&file.name, object);
        for (s, sec) in object.sections.iter().enumerate() {
            if let Some(p) = places[s] {
                // (Added: a contribution of its own, after.)
                let crc = data_crc(&object.sections[s]);
                let characteristics = aligned(sec.characteristics, sec.alignment());
                if patcher.last.places.get(&ids[s]).is_none() {
                    if sec.size != 0 {
                        added_contribs.push((p.rva, sec.size, characteristics, m, crc));
                    }
                    continue;
                }
                // (By where it was: a moved one's contribution moves.)
                let was = patcher.last.places.get(&ids[s]).unwrap_or(p);
                sizes.insert(was.rva, (p.rva, sec.size, characteristics, crc));
            }
        }
        let d = if matches!(types[f], Types::Lost) {
            ObjectDebug::default()
        } else {
            object_debug(
                object,
                0..object.sections.len(),
                &|s| places.get(s).is_some_and(Option::is_some),
                &|s, _| Cow::Owned(patcher.relocated(object, &places, s)),
                None,
            )
        };
        let map = match types[f] {
            Types::Source(s) | Types::Server(s) => &merged.maps[s],
            Types::None | Types::Lost => &none,
        };
        let (mut list, mut runs) = (Vec::new(), Vec::new());
        let d = d.patched(&|_, _, _| {}, &mut list, &mut runs);
        let mut b = module_built(&d, map, &func_type, m, &|g| lookups.wanted(g));
        if b.cut_off != 0 || b.stream.is_malformed() {
            return Err("a changed object's debug information is damaged".to_owned());
        }
        let mut info = ModuleInfo {
            name,
            obj,
            ..ModuleInfo::default()
        };
        finish_module(
            &mut b,
            &mut names,
            &mut info.files,
            &mut new_fpo,
            &mut unknown,
        );
        let globals = std::mem::take(&mut b.stream.globals);
        // (Nothing for a stream: none, as in a full link.)
        let stream = if b.stream.is_empty() {
            None
        } else {
            info.sym_bytes = b.stream.sym_bytes();
            info.c13_bytes = b.stream.c13_bytes();
            Some(b.stream.finish())
        };
        fresh.insert(i, (info, stream, globals));
    }
    // (The imports added: each one's records after the others of its
    // `Import:` module, its DLL's and library's, and its contributions that
    // module's.)
    let import_modules: Vec<usize> = patcher
        .added_imports
        .iter()
        .map(|import| {
            let name = [&b"Import:"[..], &import.dll].concat();
            let library = full_path(&import.library).into_bytes();
            dbi.modules()
                .iter()
                .position(|m| m.name == &name[..] && m.object_name == &library[..])
                .ok_or("an import added to a DLL and library the PDB has no module of")
        })
        .collect::<Result<_, _>>()?;
    let mut grown: Vec<usize> = import_modules.clone();
    grown.sort_unstable();
    grown.dedup();
    let cpu = codeview_cpu(machine);
    for i in grown {
        let om = &dbi.modules()[i];
        let m = crate::n16(i);
        let mut s = ModuleStream::default();
        if let Some(old) = om.stream().and_then(|x| msf.stream(x).ok()) {
            let end = (om.header.sym_byte_size.get() as usize).min(old.len());
            s.add_symbols(old.get(4..end).unwrap_or(&[]), &|t, _| t, &|t| t, m);
        }
        let of_module = patcher.added_imports.iter().zip(&import_modules);
        for (import, _) in of_module.filter(|x| *x.1 == i) {
            let (rva, size) = import.name;
            added_contribs.push((rva, size, IMPORT_NAME_CHARACTERISTICS, m, 0));
            let Some((thunk, rva)) = &import.thunk else {
                import_symbols(&mut s, cpu, &import.dll);
                continue;
            };
            let (k, sec) = patcher
                .last
                .sections
                .iter()
                .enumerate()
                .find(|(_, x)| *rva >= x.rva && *rva < x.rva + x.raw_size)
                .ok_or("an added thunk outside every section")?;
            let at = (crate::n16(k + 1), rva - sec.rva);
            import_symbols(&mut s, cpu, &import.dll);
            thunk_symbols(&mut s, at, 6, thunk, m);
            added_contribs.push((*rva, 6, THUNK_CHARACTERISTICS, m, 0));
        }
        let info = ModuleInfo {
            name: om.name.to_vec(),
            obj: om.object_name.to_vec(),
            sym_bytes: s.sym_bytes(),
            ..ModuleInfo::default()
        };
        fresh.insert(i, (info, Some(s.finish()), Vec::new()));
    }
    for k in unknown {
        warnings.push(Diagnostic::warning(Code::PDB_NOT_FOUND, format!("symbol records of kind {k:#06x} kept as they were (their index fields, if any, aren't renumbered)")));
    }
    // (The last PDB's file info kept whole, if the changed modules name
    // the files they did: the others' lists aren't read.)
    let kept_files = dbi
        .module_file_counts()
        .ok()
        .filter(|c| c.len() == dbi.modules().len() && removed_module.is_none())
        .filter(|_| {
            fresh.iter().all(|(&i, (info, _, _))| {
                dbi.module_files(i).is_ok_and(|old| {
                    old.len() == info.files.len()
                        && old.iter().zip(&info.files).all(|(a, b)| *a == b)
                })
            })
        })
        .map(|counts| turbonop_pdb_write::dbi::KeptFiles {
            substream: dbi.file_info().to_vec(),
            counts,
        });
    lap("modules built");
    // The contributions: the last PDB's, the changed sections' sizes now.
    let section_rva = |section: u16| {
        patcher
            .last
            .sections
            .get(usize::from(section).wrapping_sub(1))
            .map_or(0, |s| s.rva)
    };
    // (A section and offset by RVA, the grown sections' tails theirs.)
    let section_of = |rva: u32| -> Option<(u16, u32)> {
        patcher
            .last
            .sections
            .iter()
            .enumerate()
            .find(|(_, x)| {
                let size = patcher
                    .grown
                    .iter()
                    .find(|g| g.0 == x.rva)
                    .map_or(x.virtual_size, |g| g.1);
                rva >= x.rva && rva < x.rva + size.max(1)
            })
            .map(|(i, x)| (crate::n16(i + 1), rva - x.rva))
    };
    let mut contribs: Vec<Contrib> = dbi
        .section_contribs()
        .map_err(|e| e.to_string())?
        .iter()
        .map(|c| {
            let mut section = c.section.get();
            let mut offset = u32::try_from(c.offset.get()).unwrap_or(0);
            let size = u32::try_from(c.size.get()).unwrap_or(0);
            let module = c.module_index.get();
            let (now, characteristics, data_crc) = match sizes.get(&(section_rva(section) + offset))
            {
                Some(&(rva, now, chars, crc)) if fresh.contains_key(&usize::from(module)) => {
                    if let Some((s, o)) = section_of(rva) {
                        (section, offset) = (s, o);
                    }
                    (now, chars, crc)
                }
                _ => (size, c.characteristics.get(), c.data_crc.get()),
            };
            Contrib {
                section,
                offset,
                size: now,
                characteristics,
                module,
                data_crc,
                reloc_crc: c.reloc_crc.get(),
            }
        })
        .collect();
    // (The import tables a patch adds entries to: each entry's, as its
    // DLL's first one's but its own module's, the terminators' after them.)
    if !patcher.import_tables.is_empty() {
        // (Pointers: a patch adds imports to 64-bit images alone.)
        let entry = 8;
        let at = |rva: u32| {
            contribs
                .iter()
                .position(|c| section_rva(c.section) + c.offset == rva)
        };
        let mut added = Vec::new();
        let mut ends = Vec::new();
        for t in &patcher.import_tables {
            let first = at(t.rva).ok_or("an import table without a contribution")?;
            let end = at(t.rva + entry * t.was).ok_or("an import table without an end")?;
            ends.push((end, entry * (t.now - t.was)));
            let first = contribs[first];
            let of_module = patcher.added_imports.iter().zip(&import_modules);
            added.extend(
                of_module
                    .filter(|(import, _)| import.table == t.addresses)
                    .map(|(import, &m)| Contrib {
                        offset: first.offset + entry * import.entry,
                        module: crate::n16(m),
                        ..first
                    }),
            );
        }
        for (end, by) in ends {
            contribs[end].offset += by;
        }
        contribs.extend(added);
    }
    // (Removed sections' contributions left out.)
    if !patcher.removed.is_empty() {
        contribs.retain(|c| {
            !(fresh.contains_key(&usize::from(c.module))
                && patcher
                    .removed
                    .iter()
                    .any(|r| r.0 == section_rva(c.section) + c.offset))
        });
    }
    for &(rva, size, characteristics, module, data_crc) in &added_contribs {
        let (section, offset) = section_of(rva).ok_or("an added section outside every section")?;
        contribs.push(Contrib {
            section,
            offset,
            size,
            characteristics,
            module,
            data_crc,
            reloc_crc: 0,
        });
    }
    // (By section and offset again: moved and added ones, with them.)
    contribs.sort_by_key(|c| (c.section, c.offset));
    // The modules: the last PDB's (their streams kept), the changed ones
    // afresh.
    let mut modules: Vec<(ModuleInfo, Option<Vec<u8>>)> = Vec::new();
    let mut kept: Vec<Option<u32>> = Vec::new();
    let mut globals: Vec<Vec<u8>> = Vec::new();
    let mut fresh_globals: turbonop_hash::Map<usize, usize> = turbonop_hash::Map::default();
    for (i, om) in dbi.modules().iter().enumerate() {
        if Some(i) == removed_module {
            continue;
        }
        if let Some((mut info, stream, g)) = fresh.remove(&i) {
            // (An `Import:` module's is its first thunk's, which a patch, which
            // adds thunks after the others, leaves.)
            info.first = if om.name.starts_with(b"Import:") {
                Contrib::from(&om.header.section_contrib)
            } else {
                first_contribution(&contribs, i)
            };
            info.pdb_path_ni = om.header.pdb_file_path_name_index.get();
            if !g.is_empty() {
                fresh_globals.insert(i, globals.len());
                globals.push(g);
            }
            if stream.is_some() {
                kept.push(None);
            }
            modules.push((info, stream));
            continue;
        }
        let h = om.header;
        let info = ModuleInfo {
            name: om.name.to_vec(),
            obj: om.object_name.to_vec(),
            stream: None,
            sym_bytes: h.sym_byte_size.get(),
            c13_bytes: h.c13_byte_size.get(),
            files: if kept_files.is_some() {
                ModuleFiles::default()
            } else {
                dbi.module_files(i)
                    .map(|v| v.into_iter().collect())
                    .unwrap_or_default()
            },
            // (As the last PDB has it: the link writes no first
            // contribution for some modules, the DLLs' and its own.)
            first: Contrib::from(&h.section_contrib),
            pdb_path_ni: h.pdb_file_path_name_index.get(),
        };
        match om.stream() {
            Some(s) => {
                kept.push(Some(s));
                modules.push((info, Some(Vec::new())));
            }
            None => modules.push((info, None)),
        }
    }
    // (The added objects' modules, after the last PDB's, in order.)
    for i in dbi.modules().len()..dbi.modules().len() + added_modules {
        let Some((mut info, stream, g)) = fresh.remove(&i) else {
            continue;
        };
        info.first = first_contribution(&contribs, i);
        if !g.is_empty() {
            fresh_globals.insert(i, globals.len());
            globals.push(g);
        }
        if stream.is_some() {
            kept.push(None);
        }
        modules.push((info, stream));
    }
    if let Some(gone) = removed_module {
        let lower = |m: u16| {
            if usize::from(m) > gone { m - 1 } else { m }
        };
        contribs.retain(|c| usize::from(c.module) != gone);
        for c in &mut contribs {
            c.module = lower(c.module);
        }
        for (info, _) in &mut modules {
            if info.first.module != 0xFFFF {
                info.first.module = lower(info.first.module);
            }
        }
        fresh_globals = fresh_globals
            .into_iter()
            .map(|(i, b)| (if i > gone { i - 1 } else { i }, b))
            .collect();
    }
    lap("contributions and modules");
    // The section headers, as they were (but the virtual sizes of those
    // that grew into their tails); the EC names too.
    let mut headers = dbi
        .debug_stream(turbonop_pdb_write::dbi::debug_stream::SECTION_HEADERS)
        .and_then(|s| msf.stream(s).ok())
        .map(|d| d.to_vec())
        .unwrap_or_default();
    for h in headers.as_chunks_mut::<40>().0 {
        let rva = u32::from_le_bytes(h[12..16].try_into().expect("4"));
        if let Some(&(_, size)) = patcher.grown.iter().find(|g| g.0 == rva) {
            let size = size.max(crate::patch::span_to_next(&patcher.last.sections, rva));
            h[8..12].copy_from_slice(&size.to_le_bytes());
        }
    }
    let sections: Vec<(u32, u32)> = headers
        .as_chunks::<40>()
        .0
        .iter()
        .map(|h| {
            (
                u32::from_le_bytes(h[36..40].try_into().expect("4")),
                u32::from_le_bytes(h[8..12].try_into().expect("4")),
            )
        })
        .collect();
    let mut ec_names = StringTable::default();
    if let Ok(old_ec) = dbi.ec_names() {
        let mut strings: Vec<(u32, &[u8])> = old_ec.iter().collect();
        strings.sort_unstable_by_key(|s| s.0);
        for (_, s) in strings {
            ec_names.insert(s);
        }
    }
    // The GSI: the changed modules' globals, the publics kept. (Past as
    // many dead bytes as live, made afresh: from every module's globals, the
    // unchanged ones' as the side file keeps them.)
    let st = match read_ahead {
        Some((k, st)) if k == last_key => Some(st),
        _ => crate::incremental::load_gsi(&ilk.side(kind::GSI), last_key),
    }
    .ok_or("the last PDB's GSI state isn't at hand")?;
    // (A module removed: the GSI made afresh, every module's references
    // numbered as they are now.)
    let afresh = !st.worth_updating() || removed_module.is_some();
    lap("the GSI's state read");
    let mut gsi_modules: Vec<GsiModule> = st
        .modules
        .indices()
        .into_iter()
        .map(|(k, index)| (k, index, None))
        .collect();
    let mut module_globals: Vec<crate::incremental::ModuleGlobals> = Vec::new();
    let mut keys = module_keys.clone();
    for (i, (info, _)) in modules.iter().enumerate() {
        let key = keys.next(&info.name, &info.obj);
        if let Some(&b) = fresh_globals.get(&i) {
            gsi_modules.retain(|g| g.0 != key);
            gsi_modules.push((key.clone(), crate::n16(i), Some(Some(b))));
            module_globals.push(crate::incremental::ModuleGlobals {
                key,
                records: globals[b].clone(),
                unchanged: false,
            });
        } else if st.modules.contains_key(&key) {
            module_globals.push(crate::incremental::ModuleGlobals {
                key,
                records: Vec::new(),
                unchanged: true,
            });
        }
    }
    if afresh {
        let kept_now = crate::incremental::load_globals(&ilk.side(kind::GLOBALS), last_key)
            .ok_or("the last PDB's globals aren't at hand")?;
        let mut all: Vec<Vec<u8>> = Vec::new();
        let mut every: Vec<GsiModule> = Vec::new();
        let mut keys = module_keys;
        for (i, (info, _)) in modules.iter().enumerate() {
            let key = keys.next(&info.name, &info.obj);
            // (A kept module's references set to its number now, as when a
            // relink copies it.)
            // (A changed module's too: built with its number before a
            // module was removed.)
            let records = match fresh_globals.get(&i) {
                Some(&b) => {
                    let mut v = globals[b].clone();
                    set_module(&mut v, crate::n16(i));
                    v
                }
                None => {
                    let mut v = kept_now.get(&key).map(<[u8]>::to_vec).unwrap_or_default();
                    set_module(&mut v, crate::n16(i));
                    v
                }
            };
            if !records.is_empty() {
                every.push((key, crate::n16(i), Some(Some(all.len()))));
                all.push(records);
            }
        }
        let publics = publics_moved(
            &last,
            &headers,
            &patcher.moved_symbols,
            &patcher.added_symbols,
            &patcher.removed_names,
        )?;
        let hash = crate::incremental::publics_hash(&publics);
        drop(lookups);
        sort_frames(&mut new_fpo);
        let input = Input {
            machine,
            age: 1,
            signature: time_stamp,
            stripped: false,
            merged,
            modules: modules
                .into_iter()
                .map(|(info, s)| (info, s.map(StreamBytes::from)))
                .collect(),
            contribs,
            sections,
            section_headers: headers,
            publics,
            globals: all,
            names,
            ec_names,
            new_fpo,
            debug_streams: Vec::new(),
            gsi_update: None,
            gsi_built: None,
            file_info: kept_files,
            ahead: None,
            named_streams,
        };
        let updated = turbonop_pdb_write::update(&old, input, &kept)?;
        lap("the update made, the GSI afresh");
        let gsi = updated
            .gsi
            .as_ref()
            .map(|g| gsi_state_of(&g.offsets, g.publics_bytes, &g.globals, &every, hash));
        drop(dbi);
        drop(last);
        drop(old);
        return Ok(BuiltPdb {
            written: PdbOut::Updated(updated),
            file: None,
            warnings,
            hashes: record_hashes,
            module_globals,
            last: Some((last_key, last_known)),
            kept_globals: Some(kept_now),
            gsi,
            gsi_changes: None,
            servers,
        });
    }
    lap("the GSI's modules");
    // (What of the GSI's state changes: the changed modules, and the records
    // kept once they had or have.)
    let touched: Vec<Vec<u8>> = gsi_modules
        .iter()
        .filter(|g| g.2.is_some())
        .map(|g| g.0.clone())
        .collect();
    let mut shared: Vec<crate::incremental::Id> = touched
        .iter()
        .filter_map(|k| st.modules.get(k))
        .flat_map(|m| m.shared)
        .collect();
    // (The publics kept, but the moved symbols': all made again, those at
    // their new addresses.)
    let whole = || {
        publics_moved(
            &last,
            &headers,
            &patcher.moved_symbols,
            &patcher.added_symbols,
            &patcher.removed_names,
        )
    };
    let moved_publics = if patcher.moved_symbols.is_empty() && patcher.removed_names.is_empty() {
        None
    } else if patcher.removed_names.is_empty() {
        Some(publics_delta(
            &headers,
            &patcher.moved_symbols,
            &patcher.added_symbols,
        )?)
    } else {
        Some(PublicsChange::Whole(whole()?))
    };
    lap(&format!(
        "the publics moved ({} moved, {} added, {} removed)",
        patcher.moved_symbols.len(),
        patcher.added_symbols.len(),
        patcher.removed_names.len()
    ));
    let (gsi_update, gsi_state) = update_gsi(
        st,
        moved_publics,
        &whole,
        &globals,
        &gsi_modules,
        &old,
        timing,
    )?;
    shared.extend(
        touched
            .iter()
            .filter_map(|k| gsi_state.modules.get(k))
            .flat_map(|m| m.shared),
    );
    shared.sort_unstable();
    shared.dedup();
    drop(lookups);
    lap("the GSI updated");
    sort_frames(&mut new_fpo);
    let input = Input {
        machine,
        age: 1,
        signature: time_stamp,
        stripped: false,
        merged,
        modules: modules
            .into_iter()
            .map(|(info, s)| (info, s.map(StreamBytes::from)))
            .collect(),
        contribs,
        sections,
        section_headers: headers,
        publics: Vec::new(),
        globals: Vec::new(),
        names,
        ec_names,
        new_fpo,
        debug_streams: Vec::new(),
        gsi_update: Some(gsi_update),
        gsi_built: None,
        file_info: kept_files,
        ahead: None,
        named_streams,
    };
    let updated = turbonop_pdb_write::update(&old, input, &kept)?;
    lap("the update made");
    let kept_globals = crate::incremental::load_globals(&ilk.side(kind::GLOBALS), last_key);
    lap("the kept globals read");
    drop(dbi);
    drop(last);
    drop(old);
    lap("the last PDB given up");
    Ok(BuiltPdb {
        written: PdbOut::Updated(updated),
        file: None,
        warnings,
        hashes: record_hashes,
        module_globals,
        last: Some((last_key, last_known)),
        kept_globals,
        gsi: Some(gsi_state),
        gsi_changes: Some((touched, shared)),
        servers,
    })
}

/// `/PDBINJECT:MAPFILE`'s stream, as link.exe 14.52 writes it: a 32-byte
/// header (`SLPM`, version 1, algorithm 1 (zstd), its size, then the
/// compressed and the whole sizes, u64 each), then the map as a zstd frame.
fn compressed_map(text: &[u8]) -> Vec<u8> {
    let frame =
        ruzstd::encoding::compress_to_vec(text, ruzstd::encoding::CompressionLevel::Fastest);
    let mut out = Vec::with_capacity(32 + frame.len());
    out.extend_from_slice(b"SLPM");
    for v in [1u32, 1, 32] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&(frame.len() as u64).to_le_bytes());
    out.extend_from_slice(&(text.len() as u64).to_le_bytes());
    out.extend_from_slice(&frame);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_options_are_listed_without_the_inputs() {
        let words = [
            "/nologo",
            "a.obj",
            "/out:b c.dll",
            "-export:f",
            "/TURBONOP:threads:1",
        ];
        assert_eq!(
            options_given(&words.map(str::to_owned)),
            " /nologo \"/out:b c.dll\" -export:f"
        );
    }

    #[test]
    fn options_too_long_for_the_record_are_left_out() {
        let block = |n: usize| environment_block(&[("pdb", "p")], &"x".repeat(n));
        assert_eq!(block(2), b"\0pdb\0p\0cmd\0xx\0\0");
        // (What's around the options: 13 bytes.)
        assert_eq!(block(0xFFFC - 13).len(), 0xFFFC);
        assert_eq!(block(0xFFFC - 12), b"\0pdb\0p\0\0");
    }

    /// A library's member's type server is looked for beside the library
    /// (as link.exe finds the Visual C++ libraries'), whatever parentheses
    /// the library's path and the member's name hold.
    #[test]
    fn a_members_type_server_is_looked_for_beside_its_library() {
        let dir =
            std::env::temp_dir().join(format!("turbonop-link-server (x86)-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let lib = dir.join("LIBCMT (1).lib");
        std::fs::write(&lib, b"!<arch>\n").unwrap();
        let lib = lib.display().to_string();
        let member = format!(r"{lib}(F:\1\s\objr\amd64\cpu_disp (2).obj)");
        assert_eq!(library_path(&member), Some(lib.as_str()));
        assert_eq!(library_path("a.obj"), None);
        let server = r"F:\1\s\binaries\amd64ret\lib\amd64\libcmt.amd64.pdb";
        assert_eq!(
            server_candidates(server, &member, true, None),
            [PathBuf::from(server), dir.join("libcmt.amd64.pdb")]
        );
        // An object of the command line: its own directory.
        let object = dir.join("a.obj").display().to_string();
        assert_eq!(
            server_candidates(server, &object, false, Some(Path::new("out/x.pdb"))),
            [
                PathBuf::from(server),
                dir.join("libcmt.amd64.pdb"),
                Path::new("out").join("libcmt.amd64.pdb")
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A debug section's subsections, and whether they are all of it.
    #[test]
    fn subsections_end_where_one_is_damaged() {
        let sub = |kind: u32, len: u32, data: &[u8]| {
            [&kind.to_le_bytes()[..], &len.to_le_bytes()[..], data].concat()
        };
        let of = |signature: u32, rest: &[&[u8]]| {
            let section = [&signature.to_le_bytes()[..], &rest.concat()].concat();
            let mut subsections = Subsections::of(&section);
            let found: Vec<_> = subsections.by_ref().collect();
            (found, subsections.cut_off)
        };
        let (a, b) = (sub(0xF1, 4, &[1; 4]), sub(0xF2, 3, &[2; 3]));
        // (The last one's padding may be missing.)
        assert_eq!(
            of(4, &[&a, &b]),
            (vec![(0xF1, 12..16), (0xF2, 24..27)], false)
        );
        let past_the_end = sub(0xF2, 4, &[2; 3]);
        assert_eq!(of(4, &[&a, &past_the_end]), (vec![(0xF1, 12..16)], true));
        assert_eq!(of(4, &[&a, &[0xF2, 0, 0]]), (vec![(0xF1, 12..16)], true));
        let ignored = sub(0x8000_00F1, 4, &[1; 4]);
        assert_eq!(of(4, &[&ignored, &a]), (vec![(0xF1, 24..28)], false));
        // (An old one, its symbols alone; none; of no known kind; too short.)
        assert_eq!(of(2, &[&[7; 6]]), (vec![(sub::SYMBOLS, 4..10)], false));
        assert_eq!(of(4, &[]), (vec![], false));
        assert_eq!(of(5, &[&a]), (vec![], true));
        for (section, cut_off) in [(&[][..], false), (&[4, 0][..], true)] {
            let mut subsections = Subsections::of(section);
            assert_eq!(subsections.next(), None);
            assert_eq!(subsections.cut_off, cut_off);
        }
    }

    #[test]
    fn modules_number_at_most_what_a_pdb_holds() {
        assert!(too_many_modules(MOST_MODULES).is_none());
        let e = too_many_modules(MOST_MODULES + 1).unwrap();
        assert!(e.number() == 1318 && e.is_fatal());
    }
}
