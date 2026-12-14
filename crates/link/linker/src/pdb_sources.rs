//! The files the command line puts in the PDB as they are: `/NATVIS`'s
//! (visualizers) and `/SOURCELINK`'s (where a debugger finds the sources).

use crate::config::{PdbSource, PdbSourceKind};
use crate::diagnostic::{Code, Diagnostic};
use turbonop_pdb_write::StringTable;
use turbonop_pdb_write::module::ModuleStream;

/// A file for the PDB, read: its name as given, its full path, its bytes.
pub struct SourceFile {
    pub kind: PdbSourceKind,
    pub given: String,
    pub full: String,
    pub bytes: Vec<u8>,
}

/// The files `sources`, read (on every core), in the command line's order.
/// One that can't be read is LNK1104, and an empty one LNK1136, as
/// link.exe: the first kind of either first, the visualizers before the
/// source links.
pub fn read(sources: &[PdbSource]) -> Result<Vec<SourceFile>, Diagnostic> {
    let read = turbonop_par::map(sources, 1, |s| std::fs::read(&s.path).ok());
    let by_kind = || {
        [PdbSourceKind::Natvis, PdbSourceKind::SourceLink]
            .into_iter()
            .flat_map(|kind| {
                let all = sources.iter().zip(&read);
                all.filter(move |(s, _)| s.kind == kind)
            })
    };
    if let Some((s, _)) = by_kind().find(|(_, bytes)| bytes.is_none()) {
        let message = format!("cannot open file '{}'", s.path.display());
        return Err(Diagnostic::error(Code::CANNOT_OPEN_FILE, message));
    }
    if let Some((s, _)) = by_kind().find(|(_, bytes)| bytes.as_ref().is_some_and(Vec::is_empty)) {
        let error = Diagnostic::error(
            Code::UNKNOWN_FILE_KIND,
            "not a file of a known kind, or a damaged one",
        );
        return Err(error.about(&s.path.to_string_lossy()));
    }
    let files = sources.iter().zip(read).map(|(s, bytes)| {
        let given = s.path.to_string_lossy().into_owned();
        SourceFile {
            kind: s.kind,
            full: crate::paths::full_path(&given),
            given,
            bytes: bytes.unwrap_or_default(),
        }
    });
    Ok(files.collect())
}

/// What [`add`] makes: `* Linker *`'s source files, and the named streams
/// (name, bytes).
#[derive(Default)]
pub struct Added {
    pub files: Vec<Vec<u8>>,
    pub streams: Vec<(String, Vec<u8>)>,
}

/// The files in the PDB, as link.exe 14.52 puts them there:
///
/// - `* Linker *` names each one (one given twice, twice) as a source file
///   by its full path, with its SHA-256 among its file checksums
///   (`linker`'s subsection; the names into `names`);
/// - each visualizer is an injected source ([`injected`]);
/// - each source link is a stream, `sourcelink$1` and so on, and the next
///   number's is there too, empty.
pub fn add(
    sources: &[SourceFile],
    linker: &mut ModuleStream,
    names: &mut StringTable,
    time_stamp: u32,
) -> Added {
    if sources.is_empty() {
        return Added::default();
    }
    let mut checksums = Vec::new();
    let mut files = Vec::new();
    for s in sources {
        use sha2::Digest;
        checksums.extend_from_slice(&names.insert(s.full.as_bytes()).to_le_bytes());
        checksums.extend_from_slice(&[32, 3]); // SHA-256's size and kind
        checksums.extend_from_slice(&sha2::Sha256::digest(&s.bytes));
        checksums.resize(checksums.len().next_multiple_of(4), 0);
        files.push(s.full.clone().into_bytes());
    }
    linker.add_subsection(
        turbonop_codeview::lines::subsection::DEBUG_S_FILECHKSMS,
        &checksums,
    );
    let mut streams = injected(&of(sources, PdbSourceKind::Natvis), names, time_stamp);
    let links = of(sources, PdbSourceKind::SourceLink);
    for (i, s) in links.iter().enumerate() {
        streams.push((source_link_stream(i), s.bytes.clone()));
    }
    if !links.is_empty() {
        streams.push((source_link_stream(links.len()), Vec::new()));
    }
    Added { files, streams }
}

/// Those of `sources` of kind `kind`.
fn of(sources: &[SourceFile], kind: PdbSourceKind) -> Vec<&SourceFile> {
    sources.iter().filter(|s| s.kind == kind).collect()
}

/// The stream's name of source link `i` (counted from 0).
fn source_link_stream(i: usize) -> String {
    format!("sourcelink${}", i + 1)
}

/// The virtual name of the injected source given as `given`: in lower
/// case, each `/` a `\`.
fn virtual_name(given: &str) -> String {
    given.to_lowercase().replace('/', "\\")
}

/// The stream's name of the injected source given as `given`.
fn injected_stream(given: &str) -> String {
    format!("/src/files/{}", virtual_name(given))
}

/// The streams of the injected sources `natvis`: `/src/headerblock`, with
/// an entry for each (its name as given, no object, its
/// [`virtual_name`]), then each one's contents, the last one given of a
/// virtual name kept. The header's time is the image's time stamp's.
fn injected(
    natvis: &[&SourceFile],
    names: &mut StringTable,
    time_stamp: u32,
) -> Vec<(String, Vec<u8>)> {
    if natvis.is_empty() {
        return Vec::new();
    }
    let mut entries = Vec::new();
    let mut streams: Vec<(String, Vec<u8>)> = Vec::new();
    for n in natvis {
        entries.push(turbonop_pdb_write::streams::SourceFile {
            file: names.insert(n.given.as_bytes()),
            object: names.insert(b""),
            virtual_name: names.insert(virtual_name(&n.given).as_bytes()),
            sig: turbonop_core::crc32::update(0, &n.bytes),
            size: crate::n32(n.bytes.len()),
        });
        let name = injected_stream(&n.given);
        match streams.iter_mut().find(|s| s.0 == name) {
            Some(s) => s.1.clone_from(&n.bytes),
            None => streams.push((name, n.bytes.clone())),
        }
    }
    // (A FILETIME: 100 ns since 1601.)
    let filetime = (u64::from(time_stamp) + 11_644_473_600) * 10_000_000;
    let block = turbonop_pdb_write::streams::source_header_block(1, filetime, &entries);
    streams.insert(0, ("/src/headerblock".to_owned(), block));
    streams
}

/// The last PDB's streams of these files, for a patch to keep: as many of
/// each kind as `sources` now (the command line's options are the same),
/// each as it was. An error if one changed: a full link then makes them
/// (and `* Linker *`'s checksums) again.
pub fn kept(
    last: &turbonop_pdb::Pdb<'_>,
    sources: &[PdbSource],
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let info = last.info();
    let mut named: Vec<(u32, &[u8])> = info
        .named_streams()
        .iter()
        .filter(|(name, _)| name.starts_with(b"/src/") || name.starts_with(b"sourcelink$"))
        .map(|&(name, s)| (s, name))
        .collect();
    // (In the order the last PDB numbered them.)
    named.sort_unstable();
    let mut streams: Vec<(String, Vec<u8>)> = Vec::new();
    for (s, name) in named {
        let bytes = last.msf().stream(s).map_err(|e| e.to_string())?;
        streams.push((String::from_utf8_lossy(name).into_owned(), bytes.to_vec()));
    }
    let now = read(sources).map_err(|e| e.message)?;
    let is_kept =
        |name: &str, s: &SourceFile| streams.iter().any(|k| k.0 == name && k.1 == s.bytes);
    for n in of(&now, PdbSourceKind::Natvis) {
        if !is_kept(&injected_stream(&n.given), n) {
            return Err(format!("a /NATVIS file changed: {}", n.given));
        }
    }
    for (i, s) in of(&now, PdbSourceKind::SourceLink).into_iter().enumerate() {
        if !is_kept(&source_link_stream(i), s) {
            return Err(format!("a /SOURCELINK file changed: {}", s.given));
        }
    }
    Ok(streams)
}
