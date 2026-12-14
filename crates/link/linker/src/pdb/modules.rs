//! The objects' modules: each one's symbols and lines, relocated and with its
//! types renumbered, on its own core.

use crate::diagnostic::{Code, Diagnostic};
use crate::index::{FileId, List, Place, SectionId};
use crate::object::{Object, Selection, scn};
use crate::paths::module_key;
use crate::resolve::{FileKind, Resolved};
use crate::subsections::Subsections;
use crate::type_records::kind_of;
use crate::write::{Patch, PatchList};
use std::borrow::Cow;
use turbonop_codeview::lines::subsection;
use turbonop_codeview::symbols::kind as symbol_kind;
use turbonop_pdb_write::StringTable;
use turbonop_pdb_write::dbi::{Contrib, ModuleInfo};
use turbonop_pdb_write::merge::{IndexMap, MergedIndex, SourceIndex};
use turbonop_pdb_write::module::ModuleStream;

/// Whether an object's section is debug information that stays: a
/// `.debug$S` not a COMDAT's, or one whose COMDAT is in the image.
pub fn kept_debug(object: &Object, placed: &dyn Fn(SectionId) -> bool, s: SectionId) -> bool {
    match object.sections[s].comdat {
        Some(Selection::Associative(parent)) => placed(parent),
        Some(_) => false,
        None => true,
    }
}

/// LNK4209, about object `name`.
pub fn damaged_debug_info(name: &str) -> Diagnostic {
    let message = "debug information is damaged, and left out from there on";
    Diagnostic::warning(Code::DAMAGED_DEBUG_INFORMATION, message.to_owned()).about(name)
}

/// Section `s` of an object: its bytes, its patches added to a list.
type Relocated<'a> = dyn Fn(SectionId, &mut Vec<Patch>) -> Cow<'static, [u8]> + 'a;

/// An object's debug information (its sections `of`): its `.debug$S` sections the link keeps
/// (`placed`: whether a section is in the image), each relocated
/// (`relocated`: its bytes, and patches that relocate them), and their
/// subsections; and its kept `.debug$F` sections' FPO records (x86's),
/// relocated.
/// (With `later` (object `f`'s), its `.debug$S` sections' patches are
/// made once its module is built, not held
/// for every object at once: chrome.dll's are 0.7 GB.)
pub fn object_debug(
    object: &Object,
    of: impl Iterator<Item = SectionId>,
    placed: &dyn Fn(SectionId) -> bool,
    relocated: &Relocated<'_>,
    later: Option<FileId>,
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
            let origin = later.map(|f| (f, s));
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

/// The module number of what is in none.
pub const NO_MODULE: u16 = u16::MAX;

/// The most modules a PDB can have: each is known by a 16-bit number, and
/// its stream by another, beside the PDB's other streams (under 32).
pub const MOST_MODULES: usize = NO_MODULE as usize - 32;

/// LNK1318, if `count` modules are more than a PDB can have.
pub fn too_many_modules(count: usize) -> Option<Diagnostic> {
    (count > MOST_MODULES).then(|| {
        Diagnostic::error(
            Code::TOO_MANY_MODULES,
            format!("too many objects for a PDB: {count} modules, of {MOST_MODULES} at most"),
        )
    })
}

/// How many objects' modules are built at once (see `build`'s step 4).
pub const MODULE_BATCH: usize = 4096;

/// Module streams written into the PDB's file a batch at a time, as each
/// batch is finished, on a thread of its own (on every core: modules
/// placed one after another written together), their records then given
/// back. The next batch waits only if the one before last isn't written.
///
/// Dropped, it waits for its thread too: a link that ends early then leaves
/// nobody writing the file it removes.
pub struct ModuleWriter {
    out: turbonop_pdb_write::AheadHandle,
    /// The thread, and what sends it batches (until
    /// [`ModuleWriter::finish`] or the drop); none if the system gave none:
    /// each batch is then written as it is sent.
    thread: Option<(
        std::sync::mpsc::SyncSender<PlacedStreams>,
        std::thread::JoinHandle<()>,
    )>,
}

/// Modules' streams, and where each goes in the PDB's file.
type PlacedStreams = Vec<(turbonop_pdb_write::msf::Placed, ModuleStream)>;

/// Writes a batch of streams into the PDB's file, on every core.
fn write_batch(out: &turbonop_pdb_write::AheadHandle, batch: &PlacedStreams) {
    let chunks: Vec<_> = batch.chunks(16).collect();
    turbonop_par::map(&chunks, 1, |c| {
        let pieces: Vec<_> = c.iter().map(|(p, s)| (*p, s.pieces())).collect();
        let streams: Vec<_> = pieces.iter().map(|(p, b)| (*p, &b[..])).collect();
        out.write_consecutive(&streams);
    });
}

impl ModuleWriter {
    pub fn start(out: turbonop_pdb_write::AheadHandle) -> ModuleWriter {
        let (send, take) = std::sync::mpsc::sync_channel::<PlacedStreams>(1);
        let theirs = out.clone();
        let thread = std::thread::Builder::new().spawn(move || {
            while let Ok(batch) = take.recv() {
                write_batch(&theirs, &batch);
            }
        });
        ModuleWriter {
            out,
            thread: thread.ok().map(|thread| (send, thread)),
        }
    }

    /// Sends the streams placed among `modules` to be written: each then
    /// noted as written, where it was placed.
    pub fn send(&self, modules: &mut [(ModuleInfo, Option<ModuleStreamDone>)]) {
        let mut batch = Vec::new();
        for (_, s) in modules {
            if let Some(ModuleStreamDone::Ahead(..)) = s
                && let Some(ModuleStreamDone::Ahead(st, p)) = s.take()
            {
                *s = Some(ModuleStreamDone::Placed(p));
                batch.push((p, st));
            }
        }
        match &self.thread {
            _ if batch.is_empty() => {}
            // (The writer gone (it panicked): its panic is passed on by
            // `finish`.)
            Some((send, _)) => {
                let _ = send.send(batch);
            }
            None => write_batch(&self.out, &batch),
        }
    }

    /// Waits for every batch sent to be written.
    pub fn finish(mut self) {
        if let Err(e) = self.ended() {
            std::panic::resume_unwind(e);
        }
    }

    /// Sends no more, and waits for the thread.
    fn ended(&mut self) -> std::thread::Result<()> {
        self.thread.take().map_or(Ok(()), |(send, thread)| {
            drop(send);
            thread.join()
        })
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
pub enum ModuleStreamDone {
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

/// The name an object was compiled to, as it says itself (its
/// `S_OBJNAME`'s: the first of its symbol records).
pub fn compiled_as(object: &crate::object::Object) -> Option<&'static [u8]> {
    object
        .sections
        .iter()
        .filter(|s| s.name(object) == b".debug$S")
        .find_map(|s| {
            let data = s.data(object);
            let (_, range) =
                Subsections::of(data).find(|(kind, _)| *kind == subsection::DEBUG_S_SYMBOLS)?;
            let records = &data[range];
            let len = usize::from(u16::from_le_bytes(*records.first_chunk()?));
            let record = records.get(..2 + len).filter(|r| r.len() >= 8)?;
            let name = &record[8..];
            (kind_of(record) == symbol_kind::S_OBJNAME)
                .then(|| &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())])
        })
}

/// A module, built: its stream, and what its finishing steps need.
pub struct Built {
    /// How many of its sections are cut off: nothing of them after that is
    /// in it.
    pub cut_off: usize,
    pub stream: ModuleStream,
    pub strings: Vec<u8>,
    pub checksums: Vec<u8>,
    pub frames: Vec<u8>,
    /// Copied from the last PDB: its checksums' and file statics'
    /// names are `/names`' offsets already.
    pub copied: bool,
    /// Copied: the last PDB's stream, and its symbols' and C13
    /// subsections' sizes (the stream kept as it is).
    pub old: Option<(u32, u32, u32)>,
    /// Copied: its globals as the last link kept them (its module's
    /// number now).
    pub kept_globals: Option<Vec<u8>>,
    /// Copied, its globals where they are in the last PDB (see
    /// `last_gsi`): `kept_globals` empty.
    pub in_gsi: bool,
}

/// The frame data records (32 bytes each) in order of their RVA, as link.exe
/// writes them, whatever order the modules gave them in.
pub fn sort_frames(new_fpo: &mut Vec<u8>) {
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
pub fn first_contribution(contribs: &[Contrib], module: usize) -> Contrib {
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
pub fn finish_module(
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
        b.stream.add_subsection(subsection::DEBUG_S_FILECHKSMS, &c);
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
pub fn module_built(
    d: &Patched<'_>,
    map: &IndexMap,
    func_type: &(dyn Fn(MergedIndex) -> MergedIndex + Sync),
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
    func_type: &(dyn Fn(MergedIndex) -> MergedIndex + Sync),
    m: u16,
    typedef_kept: &dyn Fn(&[u8]) -> bool,
) -> Built {
    let mut strings = Vec::new();
    let mut checksums = Vec::new();
    let mut frames = Vec::new();
    let remap = |ti: SourceIndex, id: bool| map.map(ti, id);
    // (The stream's room made once: the records grow only by their padding,
    // and leave for the globals (on chrome.dll, 2.5 of 3.8 GB stay; the
    // globals kept, 0.7 GB, are under a quarter in most modules); the
    // subsections grow by their headers and padding.)
    // (And the symbols' room for the C13 subsections and the file
    // checksums' subsection, put after them when the stream is finished.)
    let (mut symbols, mut c13, mut checksums_len) = (0usize, 0usize, 0usize);
    for (kind, _, range) in &d.debug.subsections {
        match *kind {
            subsection::DEBUG_S_SYMBOLS => symbols += range.len(),
            subsection::DEBUG_S_LINES
            | subsection::DEBUG_S_CROSSSCOPEIMPORTS
            | subsection::DEBUG_S_CROSSSCOPEEXPORTS
            | subsection::DEBUG_S_INLINEELINES => {
                c13 += range.len() + 12;
            }
            subsection::DEBUG_S_FILECHKSMS if checksums_len == 0 => checksums_len = range.len(),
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
            subsection::DEBUG_S_SYMBOLS => {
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
            subsection::DEBUG_S_STRINGTABLE if strings.is_empty() => {
                strings = patched().into_owned();
            }
            subsection::DEBUG_S_FILECHKSMS if checksums.is_empty() => {
                checksums = patched().into_owned();
            }
            subsection::DEBUG_S_LINES
            | subsection::DEBUG_S_CROSSSCOPEIMPORTS
            | subsection::DEBUG_S_CROSSSCOPEEXPORTS => {
                stream.add_subsection_patched(kind, data, &mut |copy| {
                    if patches.any_in(range.clone()) {
                        patches.apply(range.start, copy);
                    }
                });
            }
            subsection::DEBUG_S_INLINEELINES => {
                stream.add_subsection_patched(kind, data, &mut |v| {
                    if patches.any_in(range.clone()) {
                        patches.apply(range.start, v);
                    }
                    if v.len() >= 4 {
                        let extra = u32::from_le_bytes(v[0..4].try_into().expect("4")) == 1;
                        let mut at = 4usize;
                        while at + 12 <= v.len() {
                            let ti = u32::from_le_bytes(v[at..at + 4].try_into().expect("4"));
                            let ti = SourceIndex::new(ti);
                            v[at..at + 4].copy_from_slice(&map.map(ti, true).to_le_bytes());
                            at += 12;
                            if extra && at + 4 <= v.len() {
                                let k = u32::from_le_bytes(v[at..at + 4].try_into().expect("4"))
                                    as usize;
                                at += 4 + 4 * k;
                            }
                        }
                    }
                });
            }
            // Each subsection: a relocated base (its function's address),
            // then FRAMEDATA records (32 bytes) whose start is relative to
            // it; the records, at their addresses.
            subsection::DEBUG_S_FRAMEDATA if data.len() >= 4 => {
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
pub struct ObjectDebug {
    /// The sections: each its bytes, its patches' run of `patches`, and
    /// (if its patches are made later) its object and its index there.
    #[allow(clippy::type_complexity)]
    pub sections: Vec<(
        Cow<'static, [u8]>,
        std::ops::Range<u32>,
        Option<(FileId, SectionId)>,
    )>,
    /// The patches that relocate the sections, one run for each.
    pub patches: Vec<Patch>,
    /// Each subsection: its kind, its section, where it is in that.
    pub subsections: Vec<(u32, usize, std::ops::Range<usize>)>,
    /// FPO records (`FPO_DATA`, 16 bytes each) from `.debug$F`, relocated.
    pub fpo: Vec<u8>,
    /// The sections whose subsections end before they do
    /// ([`Subsections::cut_off`]).
    pub cut_off: Vec<usize>,
}

/// An object's debug information with its sections' patches
/// ([`ObjectDebug::patched`]): each section's run of `patches`.
pub struct Patched<'a> {
    pub debug: &'a ObjectDebug,
    pub patches: &'a [Patch],
    pub runs: &'a [std::ops::Range<u32>],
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
    pub static PATCHES: std::cell::RefCell<(Vec<Patch>, Vec<std::ops::Range<u32>>)> =
        const { std::cell::RefCell::new((Vec::new(), Vec::new())) };
}

/// Every thread's [`PATCHES`]' room given back: the modules are built.
pub fn patches_given_back() {
    turbonop_par::on_every_thread(|| PATCHES.set((Vec::new(), Vec::new())));
}

impl ObjectDebug {
    /// It with its sections' patches (`patches_into(f, s, list)`: the
    /// patches of object `f`'s section `s`, added to `list`), where
    /// [`object_debug`] left them for later: made into `list` (with each
    /// section's run of it in `runs`), lists a thread keeps from module to
    /// module (not a list made, grown and given back for each: 1.3 GB of
    /// chrome.dll's allocations).
    pub fn patched<'a>(
        &'a self,
        patches_into: &dyn Fn(FileId, SectionId, &mut Vec<Patch>),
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
    pub fn subs(&self) -> impl Iterator<Item = (u32, &[u8])> {
        self.subsections
            .iter()
            .map(|(kind, s, r)| (*kind, &self.sections[*s].0[r.clone()]))
    }
}

/// Each input section's data CRC, as link.exe gives its section
/// contribution (`inputs`: (file, section), none for what the linker
/// makes, whose CRC is 0), on every core.
///
/// Without `/OPT:ICF`, the checksum its object gives it ([`data_crc`]).
/// With it, what ICF hashed instead: the object's own checksum of the
/// section (the low half of its `.chks64` entry: the first 8 bytes of the
/// contents' SHA-256, which MSVC writes), else, for a section ICF may fold
/// (but a function's associated data other than its unwind data: LLVM's
/// exception tables), the first 4 bytes of the contents' SHA-256, and 0 for
/// the rest (link.exe hashes nothing else).
pub fn data_crcs(r: &Resolved, inputs: &[Option<(FileId, SectionId)>]) -> Vec<u32> {
    let icf = r.config.icf();
    // (Each object's `.chks64` section, if it has one: found once.)
    let checksums: List<FileId, Option<&[u8]>> = if icf {
        r.files.map_places(64, |f| match &r.files[f].kind {
            FileKind::Object { object, .. } => object
                .sections
                .iter()
                .find(|s| s.name(object) == b".chks64")
                .map(|s| s.data(object)),
            FileKind::Import { .. } => None,
        })
    } else {
        List::default()
    };
    turbonop_par::map_balanced(inputs, 256, |&input| {
        let Some((f, s)) = input else { return 0 };
        let FileKind::Object { object, .. } = &r.files[f].kind else {
            return 0;
        };
        let Some(sec) = object.sections.get(s) else {
            return 0;
        };
        if !icf {
            return data_crc(sec);
        }
        if let Some(Some(c)) = checksums.get(f) {
            let at = 8 * s.index();
            return c
                .get(at..at + 4)
                .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        }
        // (Not a function's other associated data, its exception tables in
        // .rdata: only its code and unwind data.)
        let associated_data = matches!(sec.comdat, Some(Selection::Associative(_)))
            && sec.characteristics & scn::MEM_EXECUTE == 0
            && !sec.name(object).starts_with(b".xdata");
        if !associated_data && crate::icf::is_candidate(r, f, s) {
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
pub fn data_crc(sec: &crate::object::Section) -> u32 {
    if sec.characteristics & scn::CNT_UNINITIALIZED_DATA == 0 {
        sec.checksum
    } else {
        0
    }
}

thread_local! {
    /// [`index_refs`]'s room for a record's index fields, kept on each
    /// thread (a few dozen at most).
    pub static REFS: std::cell::Cell<Vec<turbonop_codeview::type_refs::Ref>> =
        const { std::cell::Cell::new(Vec::new()) };
}

/// The type (`types`) and id (`ids`) indices, as `map` renumbers them, that
/// a debug subsection (`kind`, `data`) holds: its symbols' and its inlinee
/// lines'. (Not a simple type's, below 0x1000: no record, never a root;
/// most of a function's locals'.)
pub fn index_refs(
    kind: u32,
    data: &[u8],
    map: &IndexMap,
    refs: &mut Vec<turbonop_codeview::type_refs::Ref>,
    found: &mut dyn FnMut(MergedIndex, bool),
) {
    match kind {
        subsection::DEBUG_S_SYMBOLS => {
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
                    let ti = SourceIndex::new(u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
                    if ti.record().is_none() {
                        continue;
                    }
                    found(map.map(ti, r.id), r.id);
                }
                at = end;
            }
        }
        subsection::DEBUG_S_INLINEELINES if data.len() >= 4 => {
            let extra = u32::from_le_bytes(data[0..4].try_into().expect("4")) == 1;
            let mut at = 4usize;
            while at + 12 <= data.len() {
                let ti = u32::from_le_bytes(data[at..at + 4].try_into().expect("4"));
                let ti = SourceIndex::new(ti);
                if ti.record().is_some() {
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
pub fn copyable(r: &Resolved, unchanged: &List<FileId, bool>, last: &[u8]) -> List<FileId, bool> {
    if !unchanged.as_slice().contains(&true) || has_x86(r) {
        return List::default();
    }
    let last = turbonop_pdb::Pdb::parse(last).ok();
    let Some(dbi) = last.as_ref().and_then(|p| p.dbi().ok()) else {
        return List::default();
    };
    let mut theirs: turbonop_hash::Map<_, u32> = turbonop_hash::Map::default();
    for m in dbi.modules() {
        *theirs.entry((m.name, m.object_name)).or_default() += 1;
    }
    let keys = r.files.map_places(64, |f| match r.files[f].kind {
        FileKind::Object { .. } => Some(module_key(&r.files[f].name)),
        FileKind::Import { .. } => None,
    });
    let mut named: turbonop_hash::Map<_, u32> = turbonop_hash::Map::default();
    for key in keys.iter().flatten() {
        *named.entry(key).or_default() += 1;
    }
    r.files
        .enumerate()
        .map(|(f, file)| {
            unchanged.get(f) == Some(&true)
                && file.idata.is_none()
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

/// A module's key in the kept globals (see [`BuiltPdb::module_globals`](super::BuiltPdb::module_globals)).
pub fn globals_key(name: &[u8], obj: &[u8]) -> Vec<u8> {
    let mut k = name.to_vec();
    k.push(0);
    k.extend_from_slice(obj);
    k
}

/// The modules' keys in the kept globals ([`globals_key`]), each its own:
/// the second module of one name and object (as two members of a library
/// may be) and those after it have their number among them too.
#[derive(Clone, Default)]
pub struct ModuleKeys {
    /// The keys more than one module may have, and how many had it so far.
    repeated: turbonop_hash::Map<Vec<u8>, u32>,
}

impl ModuleKeys {
    /// Of modules of the names and objects `modules`.
    pub fn of<'m>(modules: impl Iterator<Item = (&'m [u8], &'m [u8])>) -> ModuleKeys {
        let mut seen: turbonop_hash::Set<(&[u8], &[u8])> = turbonop_hash::Set::default();
        ModuleKeys {
            repeated: modules
                .filter(|&m| !seen.insert(m))
                .map(|(name, obj)| (globals_key(name, obj), 0))
                .collect(),
        }
    }

    /// Whether more than one module may be `name` of `obj`.
    pub fn is_repeated(&self, name: &[u8], obj: &[u8]) -> bool {
        !self.repeated.is_empty() && self.repeated.contains_key(&globals_key(name, obj))
    }

    /// The key of the next module (in the PDB's order), `name` of `obj`.
    pub fn next(&mut self, name: &[u8], obj: &[u8]) -> Vec<u8> {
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
pub fn set_module(globals: &mut [u8], m: u16) {
    let mut at = 0usize;
    while at + 4 <= globals.len() {
        let len = usize::from(u16::from_le_bytes([globals[at], globals[at + 1]]));
        if len < 2 {
            break;
        }
        let kind = u16::from_le_bytes([globals[at + 2], globals[at + 3]]);
        // (Kind, then the name's checksum, the symbol's offset, the module.)
        if matches!(kind, symbol_kind::S_PROCREF..=symbol_kind::S_LPROCREF)
            && at + 14 <= globals.len()
        {
            globals[at + 12..at + 14].copy_from_slice(&(m + 1).to_le_bytes());
        }
        at += 2 + len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modules_number_at_most_what_a_pdb_holds() {
        assert!(too_many_modules(MOST_MODULES).is_none());
        let e = too_many_modules(MOST_MODULES + 1).unwrap();
        assert!(e.number() == 1318 && e.is_fatal());
    }
}
