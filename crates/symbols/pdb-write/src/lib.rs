//! Writing PDBs, as a linker does: the MSF container ([`msf`]), the info,
//! TPI and IPI streams and the `/names` table ([`streams`]), the DBI
//! stream ([`dbi`]), the globals and publics ([`gsi`]), module streams
//! ([`module`]), and merging CodeView types from many objects on every
//! core ([`merge`]). [`write()`] puts it all in a file; [`msf::Update`]
//! turns an existing file into another in place, writing only what
//! changed (an incremental link's).
//!
//! The PDB's GUID is a hash of its contents (with the GUID zeroed), so
//! the same inputs give the same file; the image's debug directory is
//! given the same GUID.

use std::mem::offset_of;
#[cfg(test)]
use turbonop_global_alloc as _;
use turbonop_pdb::info::InfoHeader;
use turbonop_pdb::msf::SN_NIL;
use turbonop_pdb::tpi::TpiHeader;

pub mod dbi;
pub mod ghash;
pub mod gsi;
pub mod merge;
pub mod module;
pub mod moved;
pub mod msf;
pub mod streams;
pub mod strip;

pub use streams::StringTable;

/// Everything a PDB holds, from the linker.
pub struct Input {
    /// The machine (`IMAGE_FILE_MACHINE_*`).
    pub machine: u16,
    /// The age (1 for a new PDB).
    pub age: u32,
    /// The signature (the image's time stamp).
    pub signature: u32,
    /// Whether it is without private symbols ([`strip::strip`]'s).
    pub stripped: bool,
    /// The types (TPI) and ids (IPI).
    pub merged: merge::Merged,
    /// The modules, each with its stream (if it has one): its bytes, or
    /// where `ahead` wrote them.
    pub modules: Vec<(dbi::ModuleInfo, Option<StreamBytes>)>,
    /// The section contributions, by section and offset.
    pub contribs: Vec<dbi::Contrib>,
    /// Each image section's characteristics and size.
    pub sections: Vec<(u32, u32)>,
    /// The image's section headers (40 bytes each).
    pub section_headers: Vec<u8>,
    /// The public symbols.
    pub publics: Vec<gsi::Public<'static>>,
    /// The GSI, built already ([`gsi::build_with`]): then `publics` is
    /// empty (and `globals` are those it was built of).
    pub gsi_built: Option<gsi::Built>,
    /// The global symbols: buffers (a module's, say) of whole records, one
    /// after another ([`gsi::records`]).
    pub globals: Vec<Vec<u8>>,
    /// The `/names` table.
    pub names: StringTable,
    /// The DBI's EC names.
    pub ec_names: StringTable,
    /// `FRAMEDATA` records (x86's new FPO), if any.
    pub new_fpo: Vec<u8>,
    /// More of the DBI's optional debug streams: each one's slot
    /// ([`dbi::debug_stream`]'s `FIXUP`, `XDATA`, `PDATA`...) and bytes;
    /// numbered after the modules' streams.
    pub debug_streams: Vec<(usize, Vec<u8>)>,
    /// Named streams (name, bytes), in the info stream's map beside
    /// `/names`: injected sources' (`/src/headerblock`, `/src/files/...`:
    /// see [`streams::source_header_block`]), `/CompressedMapFile`.
    /// Numbered after the debug streams.
    pub named_streams: Vec<(String, Vec<u8>)>,
    /// For an update ([`update`]): the globals and publics as changes to
    /// the last PDB's, made by the linker, rather than from `publics` and
    /// `globals` (which are then empty).
    pub gsi_update: Option<GsiUpdate>,
    /// The DBI's file info as the last PDB has it, kept whole: each
    /// module's [`dbi::ModuleInfo::files`] then unused (an update's, whose
    /// modules name the files they did).
    pub file_info: Option<dbi::KeptFiles>,
    /// Where streams were written already, if any were (a whole PDB's:
    /// [`write()`]'s, not [`update`]'s), and the rest is to be written
    /// ([`Written::write_rest`]).
    pub ahead: Option<Ahead>,
}

/// A stream's bytes, or where they were written already ([`Ahead`]).
pub enum StreamBytes {
    Bytes(Vec<u8>),
    Placed(msf::Placed),
}

impl From<Vec<u8>> for StreamBytes {
    fn from(b: Vec<u8>) -> StreamBytes {
        StreamBytes::Bytes(b)
    }
}

/// Where a PDB's file is written as its streams are made ([`Ahead`]),
/// from any thread.
pub trait Sink: Send + Sync {
    /// Writes `len` bytes at `at` (both multiples of [`GUID_UNIT`]):
    /// `fill` puts them in the buffer it is given (`len` bytes).
    fn write(&self, at: u64, len: usize, fill: &mut dyn FnMut(&mut [u8])) -> std::io::Result<()>;
}

/// Writes streams of a PDB into its file ([`Sink`]) as soon as each is
/// made, rather than holding them all until the file is planned: each
/// placed ([`Ahead::place`]: its blocks the next free, in the order
/// placed, so the file is the same each time) and then written, from any
/// thread ([`Ahead::write`]). Each 4 KB written is hashed as it is, for
/// the content's GUID. The rest of the file follows the placed streams
/// ([`Written::write_rest`]).
pub struct Ahead {
    /// What writes (shared with the type streams' writer, [`Ahead::write_types`]).
    writer: std::sync::Arc<AheadWriter>,
    block_size: u32,
    /// Data blocks given out ([`msf::data_block`]).
    used: u32,
    /// The type streams, if [`Ahead::write_types`] placed them.
    types: Option<TypesAhead>,
    /// The TPI, if its records were written as they were made
    /// ([`Ahead::records_out`]): where, and their length.
    tpi_written: Option<(msf::Placed, usize)>,
}

/// [`Ahead::records_out`]: a merge's type records written as the TPI.
pub struct TpiOut<'a>(std::sync::Mutex<&'a mut Ahead>);

impl merge::RecordsOut for TpiOut<'_> {
    fn records(&self, len: usize, offsets: &[u32], fill: &(dyn Fn(usize, &mut [u8]) + Sync)) {
        let mut ahead = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let head = streams::tpi_head(len, offsets, n16(stream::TPI_HASH));
        let placed = ahead.place(head.len() + len);
        ahead.writer.write_filled(placed, &head, fill);
        ahead.tpi_written = Some((placed, len));
    }
}

/// [`Ahead`]'s writing: its file, and what its writes leave (their units'
/// hashes, the first error), from any thread.
struct AheadWriter {
    sink: std::sync::Arc<dyn Sink>,
    block_size: u32,
    /// Each run written: its first [`GUID_UNIT`], and each unit's hash.
    hashes: std::sync::Mutex<Vec<(usize, Vec<u64>)>>,
    /// The first write that failed.
    failed: std::sync::Mutex<Option<std::io::Error>>,
}

/// The TPI's and IPI's streams written ahead ([`Ahead::write_types`]):
/// where each is, their hash streams (written with the rest), and the
/// thread writing them.
struct TypesAhead {
    tpi: msf::Placed,
    ipi: msf::Placed,
    tpi_hash: Vec<u8>,
    ipi_hash: Vec<u8>,
    writing: Option<turbonop_par::Aside<'static, ()>>,
}

/// Waits for the thread: a PDB given up then has nobody writing into it.
impl Drop for TypesAhead {
    fn drop(&mut self) {
        if let Some(thread) = self.writing.take() {
            let _ = thread.join();
        }
    }
}

/// The longest write of a type stream written ahead: a large stream's
/// runs written on every core, each a write.
const TYPES_RUN: usize = 8 << 20;

/// How much of a type stream's records [`AheadWriter::write_freeing`]
/// writes before giving them back: 16 runs of [`TYPES_RUN`], as many as
/// the output writes at once.
const FREED_BY: usize = 16 * TYPES_RUN;

impl Ahead {
    /// Streams written into `sink`, in blocks of `block_size`; `None` if
    /// that isn't a multiple of [`GUID_UNIT`].
    pub fn new(sink: std::sync::Arc<dyn Sink>, block_size: u32) -> Option<Ahead> {
        (block_size as usize)
            .is_multiple_of(GUID_UNIT)
            .then(|| Ahead {
                writer: std::sync::Arc::new(AheadWriter {
                    sink,
                    block_size,
                    hashes: std::sync::Mutex::new(Vec::new()),
                    failed: std::sync::Mutex::new(None),
                }),
                block_size,
                used: 0,
                types: None,
                tpi_written: None,
            })
    }

    /// Blocks for a stream of `len` bytes, to [`Ahead::write`] it into.
    pub fn place(&mut self, len: usize) -> msf::Placed {
        let p = msf::Placed {
            first: self.used,
            len,
        };
        // (Saturating: a file of so many blocks is refused when planned,
        // and nothing past a file's most is written, [`AheadWriter::runs`].)
        self.used = self.used.saturating_add(p.block_count(self.block_size));
        p
    }

    /// Where a merge's type records go as they are made
    /// ([`merge::Prepared::finish_claiming_into`]): the TPI, placed first
    /// and written on every core, its records never held.
    /// [`Ahead::write_types`] then writes the IPI.
    pub fn records_out(&mut self) -> TpiOut<'_> {
        TpiOut(std::sync::Mutex::new(self))
    }

    /// Places the TPI's and IPI's streams (header, then records: their
    /// final records, `merged`'s), and writes them on a thread of its own,
    /// on every core, their records then given back: `merged`'s are taken
    /// (none are left). Their hash streams are kept, for the rest. (The
    /// TPI, if written already ([`Ahead::records_out`]), its hash stream
    /// alone.)
    pub fn write_types(&mut self, merged: &mut merge::Merged) {
        let written = self.tpi_written;
        let tpi_len = written.map_or(merged.types.records.len(), |w| w.1);
        let ((tpi_head, tpi_hash), (ipi_head, ipi_hash)) = turbonop_par::join(
            || {
                streams::tpi_streams(
                    tpi_len,
                    &merged.types.offsets,
                    &merged.types.hashes,
                    n16(stream::TPI_HASH),
                )
            },
            || {
                streams::tpi_streams(
                    merged.ids.records.len(),
                    &merged.ids.offsets,
                    &merged.ids.hashes,
                    n16(stream::IPI_HASH),
                )
            },
        );
        let tpi = match written {
            Some((p, _)) => p,
            None => self.place(tpi_head.len() + tpi_len),
        };
        let ipi = self.place(ipi_head.len() + merged.ids.records.len());
        let types = std::mem::take(&mut merged.types.records);
        let ids = std::mem::take(&mut merged.ids.records);
        let writer = std::sync::Arc::clone(&self.writer);
        let writing = turbonop_par::aside(move || {
            if written.is_none() {
                writer.write_freeing(tpi, &tpi_head, types);
            }
            writer.write_freeing(ipi, &ipi_head, ids);
        });
        self.types = Some(TypesAhead {
            tpi,
            ipi,
            tpi_hash,
            ipi_hash,
            writing: Some(writing),
        });
    }

    /// A handle that writes into the file from another thread (streams
    /// placed here, [`Ahead::place`]), while more are placed.
    pub fn handle(&self) -> AheadHandle {
        AheadHandle(std::sync::Arc::clone(&self.writer))
    }

    /// Waits for the type streams' writer, if [`Ahead::write_types`]
    /// started one.
    fn types_written(&mut self) {
        if let Some(h) = self.types.as_mut().and_then(|t| t.writing.take())
            && let Err(e) = h.join()
        {
            std::panic::resume_unwind(e);
        }
    }

    /// Writes a stream placed at `p`, its bytes `pieces` (one after
    /// another, `p.len` in all), its last block's rest zeros.
    pub fn write(&self, p: msf::Placed, pieces: &[&[u8]]) {
        self.writer.write(p, pieces);
    }

    /// Writes streams placed one after another (each `place`d right after
    /// the last: their blocks follow on), each one's bytes in pieces, as
    /// if one stream, each padded to its last block's end: in runs as long
    /// as their blocks allow, not a write for each (a file system's cost
    /// is much the same for a small write as for a large one).
    pub fn write_consecutive(&self, streams: &[(msf::Placed, &[&[u8]])]) {
        self.writer.write_consecutive(streams);
    }

    /// Writes `len` bytes at `at` (`fill`ed), hashing each unit.
    fn write_run(&self, at: u64, len: usize, fill: &mut dyn FnMut(&mut [u8])) {
        self.writer.write_run(at, len, fill);
    }
}

/// Writes streams an [`Ahead`] placed, from any thread ([`Ahead::handle`]).
#[derive(Clone)]
pub struct AheadHandle(std::sync::Arc<AheadWriter>);

impl AheadHandle {
    /// [`Ahead::write_consecutive`].
    pub fn write_consecutive(&self, streams: &[(msf::Placed, &[&[u8]])]) {
        self.0.write_consecutive(streams);
    }
}

impl AheadWriter {
    /// [`Ahead::write`]: in runs of at most [`PART`], one after another.
    fn write(&self, p: msf::Placed, pieces: &[&[u8]]) {
        self.write_runs(p, pieces, PART);
    }

    /// A large stream (`head`, then `records`) written as
    /// [`AheadWriter::write`] does, but in runs of at most [`TYPES_RUN`],
    /// on every core, from its end, by [`FREED_BY`], each part's records
    /// given back once written: the
    /// rest of the link's memory rises as these fall (chrome.dll's types
    /// are 2.2 GB, the modules being built meanwhile). (Shrunk, a block of
    /// the system's pages gives back its end, not copied.)
    fn write_freeing(&self, p: msf::Placed, head: &[u8], mut records: Vec<u8>) {
        debug_assert_eq!(head.len() + records.len(), p.len);
        let runs = self.runs(p, TYPES_RUN);
        let mut end = runs.len();
        while end > 0 {
            let limit = runs[end - 1].1 / FREED_BY * FREED_BY;
            let start = runs[..end].partition_point(|r| r.1 < limit);
            {
                let pieces: [&[u8]; 2] = [head, &records];
                let starts = [0, head.len()];
                turbonop_par::map(&runs[start..end], 1, |&(at, from, len)| {
                    self.write_run(at, len, &mut |dst| {
                        let n = p.len.saturating_sub(from).min(dst.len());
                        msf::copy_from(&pieces, &starts, from, &mut dst[..n]);
                        dst[n..].fill(0);
                    });
                });
            }
            end = start;
            // (Each byte from this part's first run on written.)
            let keep = runs
                .get(start)
                .map_or(0, |r| r.1)
                .saturating_sub(head.len());
            if keep >= FREED_BY {
                records.truncate(keep);
                records.shrink_to_fit();
            }
        }
    }

    /// A large stream (`head`, then records `fill`ed: `fill(from, dst)`
    /// makes those at `from` among them into `dst`) written in runs of at
    /// most [`TYPES_RUN`], on every core, each made where it is written.
    fn write_filled(&self, p: msf::Placed, head: &[u8], fill: &(dyn Fn(usize, &mut [u8]) + Sync)) {
        let runs = self.runs(p, TYPES_RUN);
        turbonop_par::map(&runs, 1, |&(at, from, len)| {
            self.write_run(at, len, &mut |dst| {
                let n = p.len.saturating_sub(from).min(dst.len());
                let (data, rest) = dst.split_at_mut(n);
                let h = head.len().saturating_sub(from).min(n);
                if h > 0 {
                    data[..h].copy_from_slice(&head[from..from + h]);
                }
                if n > h {
                    fill(from + h - head.len(), &mut data[h..]);
                }
                rest.fill(0);
            });
        });
    }

    fn write_runs(&self, p: msf::Placed, pieces: &[&[u8]], most: usize) {
        let starts: Vec<usize> = pieces
            .iter()
            .scan(0, |at, piece| {
                let s = *at;
                *at += piece.len();
                Some(s)
            })
            .collect();
        debug_assert_eq!(pieces.iter().map(|x| x.len()).sum::<usize>(), p.len);
        let runs = self.runs(p, most);
        let one = |&(at, from, len): &(u64, usize, usize)| {
            self.write_run(at, len, &mut |dst| {
                let n = p.len.saturating_sub(from).min(dst.len());
                msf::copy_from(pieces, &starts, from, &mut dst[..n]);
                dst[n..].fill(0);
            });
        };
        runs.iter().for_each(one);
    }

    /// [`Ahead::write_consecutive`].
    fn write_consecutive(&self, streams: &[(msf::Placed, &[&[u8]])]) {
        let Some(&(first, _)) = streams.first() else {
            return;
        };
        let block_size = self.block_size as usize;
        let zeros = vec![0u8; block_size];
        let mut pieces: Vec<&[u8]> = Vec::with_capacity(streams.len() * 4);
        let mut len = 0usize;
        let mut next = first.first;
        for &(p, bytes) in streams {
            debug_assert_eq!(p.first, next, "placed one after another");
            next = p.first.saturating_add(p.block_count(self.block_size));
            pieces.extend_from_slice(bytes);
            let pad = p.len.next_multiple_of(block_size) - p.len;
            if pad > 0 {
                pieces.push(&zeros[..pad]);
            }
            len += p.len + pad;
        }
        self.write(
            msf::Placed {
                first: first.first,
                len,
            },
            &pieces,
        );
    }

    /// `p`'s blocks as runs to write: (file offset, offset in the stream,
    /// length), each run's blocks one after another in the file, at most
    /// `most` bytes. None if they lie past the most blocks a file may have
    /// ([`turbonop_pdb::msf::MAX_BLOCKS`]): that file is refused when it
    /// is planned, and isn't written meanwhile.
    fn runs(&self, p: msf::Placed, most: usize) -> Vec<(u64, usize, usize)> {
        let block_size = self.block_size;
        let end = u64::from(p.first) + u64::from(p.block_count(block_size));
        if end > u64::from(turbonop_pdb::msf::MAX_BLOCKS) {
            return Vec::new();
        }
        let most = (most / block_size as usize).max(1);
        let mut runs: Vec<(u64, usize, usize)> = Vec::new();
        let mut last = u32::MAX - 1;
        let mut count = 0usize;
        for i in 0..p.block_count(block_size) {
            let b = msf::data_block(block_size, p.first + i);
            let from = i as usize * block_size as usize;
            match runs.last_mut() {
                Some(r) if b == last + 1 && count < most => {
                    r.2 += block_size as usize;
                    count += 1;
                }
                _ => {
                    runs.push((
                        u64::from(b) * u64::from(block_size),
                        from,
                        block_size as usize,
                    ));
                    count = 1;
                }
            }
            last = b;
        }
        runs
    }

    /// Writes `len` bytes at `at` (`fill`ed), hashing each unit.
    fn write_run(&self, at: u64, len: usize, fill: &mut dyn FnMut(&mut [u8])) {
        let mut hashes = Vec::with_capacity(len / GUID_UNIT);
        let first = usize::try_from(at).expect("a file offset") / GUID_UNIT;
        let r = self.sink.write(at, len, &mut |dst| {
            fill(dst);
            hashes.extend(
                dst.chunks(GUID_UNIT)
                    .enumerate()
                    .map(|(k, c)| unit_hash(first + k, c)),
            );
        });
        match r {
            Ok(()) => self
                .hashes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((first, hashes)),
            Err(e) => {
                self.failed
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get_or_insert(e);
            }
        }
    }
}

/// An update's globals and publics: records appended to the last PDB's
/// symbol record stream (the old records stay where they are, those no
/// table refers to any more dead), the globals' new hash stream, and the
/// publics' new stream (`None`: the last one's kept, its records too).
pub struct GsiUpdate {
    /// The records appended to the symbol record stream.
    pub records: Vec<u8>,
    /// Records rewritten in place in the symbol record stream (offset,
    /// bytes; sorted, apart): moved publics', say.
    pub record_edits: Vec<(u32, Vec<u8>)>,
    /// The globals' hash stream.
    pub globals: Vec<u8>,
    /// The publics' stream, or `None` for the last one's.
    pub publics: Option<Vec<u8>>,
}

/// A PDB, ready to be written: its streams and where each block of the
/// file goes. It is written straight into its place ([`Written::write_into`],
/// a mapping of the output, say), never built whole in memory first.
pub struct Written {
    parts: Parts,
    plan: msf::Plan,
    /// Where streams were written ahead, if any were: the rest written
    /// with [`Written::write_rest`].
    ahead: Option<Ahead>,
    /// Its GUID (the content's, once written, unless [`Written::set_guid`]
    /// gave it one).
    pub guid: [u8; 16],
    /// Its age.
    pub age: u32,
    /// Where the GUID's bytes are in the file.
    pub guid_at: [usize; 16],
    /// Whether the GUID was given (else it is the content's).
    given: bool,
}

/// A PDB's streams' bytes.
struct Parts {
    info: Vec<u8>,
    /// Streams written already, by number.
    placed: Vec<Option<msf::Placed>>,
    tpi: (Vec<u8>, Vec<u8>),
    ipi: (Vec<u8>, Vec<u8>),
    merged: merge::Merged,
    dbi: Vec<u8>,
    names: Vec<u8>,
    gsi: gsi::Built,
    globals: Vec<Vec<u8>>,
    section_headers: Vec<u8>,
    new_fpo: Vec<u8>,
    module_streams: Vec<StreamBytes>,
    debug_streams: Vec<Vec<u8>>,
}

impl Parts {
    /// Each stream, in pieces (the type and id records after their
    /// headers, and the globals' records after the publics', in place: not
    /// copied together).
    fn pieces(&self) -> Vec<msf::Pieces<'_>> {
        let mut list: Vec<msf::Pieces<'_>> =
            // (In the order of their numbers: [`stream`].)
            vec![
                vec![],
                vec![&self.info],
                vec![&self.tpi.0, &self.merged.types.records],
                vec![&self.dbi],
                vec![&self.ipi.0, &self.merged.ids.records],
                vec![&self.names],
                vec![&self.tpi.1],
                vec![&self.ipi.1],
                vec![&self.gsi.globals],
                vec![&self.gsi.publics],
                std::iter::once(&self.gsi.records[..])
                    .chain(self.gsi.global_records.iter().map(|&(b, at, n)| {
                        &self.globals[b as usize][at as usize..(at + n) as usize]
                    }))
                    .collect(),
                vec![&self.section_headers],
                vec![&self.new_fpo],
            ];
        list.extend(self.module_streams.iter().map(|s| match s {
            StreamBytes::Bytes(b) => vec![b.as_slice()],
            StreamBytes::Placed(_) => vec![],
        }));
        list.extend(self.debug_streams.iter().map(|s| vec![s.as_slice()]));
        list
    }
}

impl Written {
    /// Where each global record is in the symbol record stream, in the
    /// order of [`Input::globals`]' buffers and their records (a copy of a
    /// record kept once: the kept one's); and how many bytes the publics'
    /// records take (first in the stream).
    pub fn global_offsets(&self) -> (&[u32], u32) {
        (&self.parts.gsi.offsets, n32(self.parts.gsi.records.len()))
    }

    /// The global records' buffers ([`Input::globals`]).
    pub fn globals(&self) -> &[Vec<u8>] {
        &self.parts.globals
    }

    /// Gives the PDB another GUID (`/Brepro`'s, from the image), in place of
    /// its content's.
    pub fn set_guid(&mut self, guid: [u8; 16]) {
        self.guid = guid;
        self.given = true;
    }

    /// The file's size.
    pub fn len(&self) -> usize {
        self.plan.size()
    }

    /// Whether the file is empty (never: it has a superblock).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Writes the file into `views`: (offset, bytes) that cover it, each
    /// starting at a multiple of 1 MB (every byte of them is written),
    /// on every core. Then the GUID: the content's (unless one was given),
    /// written into its place.
    pub fn write_into(&mut self, views: &mut [(usize, &mut [u8])]) {
        let pieces = self.parts.pieces();
        let starts = msf::piece_starts(&pieces);
        let plan = &self.plan;
        turbonop_par::for_each_chunk_mut(views, 1, |vs| {
            for (at, dst) in vs.iter_mut() {
                // (In parts, so that a view's blocks are shared out.)
                for (i, part) in dst.chunks_mut(PART).enumerate() {
                    plan.fill(&pieces, &starts, *at + i * PART, part);
                }
            }
        });
        drop(pieces);
        if !self.given {
            self.guid = content_guid_of(self.len(), views);
        }
        for (at, view) in views.iter_mut() {
            put_guid(&self.guid, &self.guid_at, *at, view);
        }
    }

    /// The file's bytes part by part ([`PART`] bytes each, the last
    /// shorter), for a writer that fills a buffer of its own for each part
    /// and writes it (unbuffered, say): see [`Filler`]. The GUID is in
    /// place if it was given; else, once each part is hashed
    /// ([`unit_hash`]), [`Written::set_content_guid`] gives it, and the
    /// parts it is in are filled and written again.
    pub fn filler(&self) -> Filler<'_> {
        let pieces = self.parts.pieces();
        let starts = msf::piece_starts(&pieces);
        Filler {
            plan: &self.plan,
            pieces,
            starts,
            guid: self.given.then_some((self.guid, self.guid_at)),
        }
    }

    /// Whether the GUID is the content's, to be known once every part is
    /// hashed (not given).
    pub fn guid_from_content(&self) -> bool {
        !self.given
    }

    /// The content's GUID, from each [`GUID_UNIT`]'s [`unit_hash`], in
    /// order: the PDB's from now on (as [`Written::write_into`] gives it).
    /// Returns the parts ([`PART`]s) it is in (to fill and write again).
    pub fn set_content_guid(&mut self, unit_hashes: &[u64]) -> Vec<usize> {
        self.guid = guid_of_units(unit_hashes.len(), |i| unit_hashes[i]);
        self.given = true;
        let mut parts: Vec<usize> = self.guid_at.iter().map(|&at| at / PART).collect();
        parts.dedup();
        parts
    }

    /// Whether streams were written ahead ([`Input::ahead`]): the file is
    /// then finished by [`Written::write_rest`], never written whole.
    pub fn written_ahead(&self) -> bool {
        self.ahead.is_some()
    }

    /// Writes the rest of a file whose streams were written ahead
    /// ([`Input::ahead`]): every other block, on every core; then the
    /// GUID (the content's, from every unit's hash, unless it was given)
    /// and the blocks it is in again. An error if any write failed, ahead
    /// or now.
    pub fn write_rest(&mut self) -> std::io::Result<()> {
        if let Some(a) = self.ahead.as_mut() {
            a.types_written();
        }
        let Some(ahead) = self.ahead.as_ref() else {
            return Err(std::io::Error::other("no streams written ahead"));
        };
        let pieces = self.parts.pieces();
        let starts = msf::piece_starts(&pieces);
        let block_size = self.plan.block_size() as usize;
        let most = (PART / block_size).max(1);
        let mut runs: Vec<(usize, usize)> = Vec::new();
        for (first, n) in self.plan.unwritten_runs() {
            let mut b = first;
            while b < first + n {
                let k = most.min(first + n - b);
                runs.push((b, k));
                b += k;
            }
        }
        let plan = &self.plan;
        let guid_at = self.guid_at;
        let given = self.given.then_some(self.guid);
        let write = |b: usize, k: usize, guid: Option<&[u8; 16]>| {
            let at = b * block_size;
            ahead.write_run(at as u64, k * block_size, &mut |dst| {
                plan.fill(&pieces, &starts, at, dst);
                if let Some(guid) = guid {
                    put_guid(guid, &guid_at, at, dst);
                }
            });
        };
        turbonop_par::map_range(runs.len(), 1, |i| {
            write(runs[i].0, runs[i].1, given.as_ref());
        });
        let failed = |ahead: &Ahead| {
            ahead
                .writer
                .failed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
        };
        if let Some(e) = failed(ahead) {
            return Err(e);
        }
        if given.is_none() {
            let mut all = std::mem::take(
                &mut *ahead
                    .writer
                    .hashes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            all.sort_unstable_by_key(|&(first, _)| first);
            let units = self.plan.size() / GUID_UNIT;
            let mut flat: Vec<u64> = Vec::with_capacity(units);
            for (first, h) in all {
                if first != flat.len() {
                    return Err(std::io::Error::other(format!(
                        "the PDB's unit {} written {}",
                        flat.len(),
                        if first < flat.len() { "twice" } else { "never" }
                    )));
                }
                flat.extend(h);
            }
            if flat.len() != units {
                return Err(std::io::Error::other("the PDB's end not written"));
            }
            let guid = guid_of_units(units, |i| flat[i]);
            let mut blocks: Vec<usize> = guid_at.iter().map(|&a| a / block_size).collect();
            blocks.dedup();
            for b in blocks {
                write(b, 1, Some(&guid));
            }
            if let Some(e) = failed(ahead) {
                return Err(e);
            }
            self.guid = guid;
            self.given = true;
        }
        Ok(())
    }

    /// The file, built in memory.
    pub fn to_vec(&mut self) -> Vec<u8> {
        /// The file's views' size ([`Written::write_into`]'s).
        const VIEW: usize = 8 << 20;
        let mut file = vec![0u8; self.len()];
        let mut parts: Vec<(usize, &mut [u8])> = file
            .chunks_mut(VIEW)
            .enumerate()
            .map(|(i, c)| (i * VIEW, c))
            .collect();
        self.write_into(&mut parts);
        drop(parts);
        file
    }
}

/// Whether the phases' times are printed (to standard error), as the
/// caller asks ([`set_timing`]).
static TIMING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Prints each phase's time from now on (`on`), or not: a linker's
/// `/TIME+`.
pub fn set_timing(on: bool) {
    TIMING.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Whether [`set_timing`] asked for the phases' times.
pub(crate) fn timing() -> bool {
    TIMING.load(std::sync::atomic::Ordering::Relaxed)
}

/// A function that prints the time since its last call, and what it was
/// (a step of `what`), if [`set_timing`] asked for the times.
pub(crate) fn laps(what: &'static str) -> impl FnMut(&str) {
    let timing = timing();
    let mut last = std::time::Instant::now();
    move |step: &str| {
        if timing {
            let ms = last.elapsed().as_secs_f64() * 1000.0;
            eprintln!("{what}: {step}: {ms:.1} ms");
        }
        last = std::time::Instant::now();
    }
}

/// Fixed streams' numbers: the format's first five, then those this
/// writer gives the others a PDB always has; the modules' after them.
pub mod stream {
    pub const OLD_DIRECTORY: usize = turbonop_pdb::stream::OLD_DIRECTORY as usize;
    pub const INFO: usize = turbonop_pdb::stream::INFO as usize;
    pub const TPI: usize = turbonop_pdb::stream::TPI as usize;
    pub const IPI: usize = turbonop_pdb::stream::IPI as usize;
    pub const NAMES: usize = 5;
    pub const TPI_HASH: usize = 6;
    pub const IPI_HASH: usize = 7;
    pub const GLOBALS: usize = 8;
    pub const PUBLICS: usize = 9;
    pub const RECORDS: usize = 10;
    pub const SECTION_HEADERS: usize = 11;
    pub const NEW_FPO: usize = 12;
    /// The first module's stream; the rest follow it, then the debug streams.
    pub const FIRST_MODULE: usize = 13;
}

/// (Its callers' numbers are checked first: see [`parts_of`].)
fn n16(n: usize) -> u16 {
    u16::try_from(n).expect("fewer than 65536 streams")
}

/// Writes the PDB (`block_size` 4096, unless the file needs larger).
pub fn write(input: Input, block_size: u32) -> Result<Written, msf::TooLarge> {
    write_in(input, &[block_size])
}

/// Writes the PDB in blocks of the first of `block_sizes` that it fits in
/// (as [`write()`]); the last's error if none. (Streams written ahead,
/// [`Input::ahead`], are in its block size: that one alone.)
pub fn write_in(mut input: Input, block_sizes: &[u32]) -> Result<Written, msf::TooLarge> {
    let age = input.age;
    let mut ahead = input.ahead.take();
    let types = ahead.as_mut().and_then(|a| a.types.as_mut()).map(|t| {
        (
            t.tpi,
            std::mem::take(&mut t.tpi_hash),
            t.ipi,
            std::mem::take(&mut t.ipi_hash),
        )
    });
    let parts = parts_of(input, &[0; 16], true, types)?;
    let mut lap = laps("  write");
    let lens: Vec<usize> = parts
        .pieces()
        .iter()
        .zip(parts.placed.iter().chain(std::iter::repeat(&None)))
        .map(|(p, placed)| match placed {
            Some(placed) => placed.len,
            None => p.iter().map(|piece| piece.len()).sum(),
        })
        .collect();
    let used = ahead.as_ref().map_or(0, |a| a.used);
    let ahead_size = ahead.as_ref().map(|a| a.block_size);
    let mut plan = Err(msf::TooLarge("no block size".to_owned()));
    for &block_size in ahead_size.as_slice().iter().chain(block_sizes) {
        plan = msf::Plan::with_placed(&lens, &parts.placed, used, block_size);
        if plan.is_ok() || ahead_size.is_some() {
            break;
        }
    }
    let plan = plan?;
    lap("msf");
    // The GUID, in the info stream's header (zero until written).
    let guid_at: [usize; 16] = std::array::from_fn(|i| {
        plan.layout()
            .file_offset(stream::INFO, offset_of!(InfoHeader, guid) + i)
    });
    Ok(Written {
        parts,
        plan,
        ahead,
        guid: [0; 16],
        age,
        guid_at,
        given: false,
    })
}

/// A PDB updated in place ([`update`]): the writes that make the last one
/// this one, in order (the superblock last), the file's length, and its
/// GUID (the last one's) and age.
pub struct Updated {
    /// The writes, to be made in order ([`msf::Update::writes`]).
    pub writes: Vec<msf::Write>,
    /// The file's length once written.
    pub len: u64,
    /// The PDB's GUID: the last one's.
    pub guid: [u8; 16],
    /// The PDB's age: the last one's and one.
    pub age: u32,
    /// Its globals and publics made afresh (no [`Input::gsi_update`]):
    /// where they landed (see [`GsiLayout`]).
    pub gsi: Option<GsiLayout>,
}

/// Where a GSI made afresh put the global records: each one's offset (see
/// [`Written::global_offsets`]), the publics' records' bytes, and the
/// globals' buffers.
pub struct GsiLayout {
    /// Each global record's offset in the symbol record stream.
    pub offsets: Vec<u32>,
    /// The publics' records' length (first in the stream).
    pub publics_bytes: u32,
    /// The global records' buffers ([`Input::globals`]).
    pub globals: Vec<Vec<u8>>,
}

/// Why an update of a PDB ([`update`]) isn't made.
#[derive(Debug)]
pub enum UpdateFailed {
    /// The PDB it would make is larger than a PDB may be.
    TooLarge(msf::TooLarge),
    /// The last PDB isn't one it can update: why.
    Other(String),
}

impl std::fmt::Display for UpdateFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpdateFailed::TooLarge(msf::TooLarge(why)) | UpdateFailed::Other(why) => {
                f.write_str(why)
            }
        }
    }
}

impl std::error::Error for UpdateFailed {}

impl From<String> for UpdateFailed {
    fn from(why: String) -> UpdateFailed {
        UpdateFailed::Other(why)
    }
}

impl From<msf::UpdateError> for UpdateFailed {
    fn from(e: msf::UpdateError) -> UpdateFailed {
        match e {
            msf::UpdateError::TooLarge(t) => UpdateFailed::TooLarge(t),
            e => UpdateFailed::Other(e.to_string()),
        }
    }
}

/// The PDB `input` describes, as an in-place update of the last one (`old`,
/// its file's bytes) that it extends (an incremental relink's): its type
/// and id records appended to the last one's (`input.merged`'s are those
/// after them: see [`merge::Merged::known`]), the modules that `kept` names
/// (by their place among the modules with streams: the last PDB's stream)
/// kept as they are, every other stream new. The GUID is the last one's,
/// the age one more. An error if `old` isn't a PDB this can update.
pub fn update(old: &[u8], mut input: Input, kept: &[Option<u32>]) -> Result<Updated, UpdateFailed> {
    if input.ahead.is_some() {
        return Err("streams written ahead of an update".to_owned().into());
    }
    let gsi_update = input.gsi_update.take();
    let mut lap = laps("  update");
    let last = turbonop_pdb::Pdb::parse(old).map_err(|e| e.to_string())?;
    let guid = last.info().guid();
    let msf = turbonop_pdb::Msf::parse(old).map_err(|e| e.to_string())?;
    let old_streams = msf.stream_count().min(stream::FIRST_MODULE);
    // (Of the type streams, only their headers: the records stay where
    // they are.)
    let head = |i: u32| -> Result<Vec<u8>, String> {
        msf.read(i, 0, size_of::<TpiHeader>() as u64)
            .map(|d| d.to_vec())
            .map_err(|e| e.to_string())
    };
    let tpi_old = head(n32(stream::TPI))?;
    let ipi_old = head(n32(stream::IPI))?;
    // (Of the hash streams, only their index offsets: their values stay
    // where they are, the new ones written after them.)
    let index_of = |head: &[u8]| -> Result<(u32, Vec<u8>), String> {
        let head: &TpiHeader =
            turbonop_core::read_at(head, 0).map_err(|_| "a TPI header too short")?;
        let s = u32::from(head.hash_stream_index.get());
        let index = &head.index_offset_buffer;
        let (at, len) = (index.offset.get(), index.length.get());
        let index = msf
            .read(s, u64::from(at), u64::from(len))
            .map(|d| d.to_vec())
            .map_err(|e| e.to_string())?;
        Ok((s, index))
    };
    lap("the last PDB parsed");
    let ((tpi_hash_old, tpi_index), (ipi_hash_old, ipi_index)) =
        (index_of(&tpi_old)?, index_of(&ipi_old)?);
    lap("the last hash streams' indices read");
    input.age = (last.info().age().checked_add(1))
        .ok_or_else(|| "the last PDB's age is the greatest there is".to_owned())?;
    let age = input.age;
    // (Updated as changes: the tables aren't made afresh, only to be
    // dropped.)
    let mut parts =
        parts_of(input, &guid, gsi_update.is_none(), None).map_err(UpdateFailed::TooLarge)?;
    lap("the streams made");
    let appended = |head: &[u8], index: &[u8], m: &merge::Stream| {
        streams::tpi_streams_appended(head, index, &m.records, &m.offsets, &m.hashes).ok_or_else(
            || {
                let old = turbonop_core::read_at::<TpiHeader>(head, 0)
                    .map_or(0, |h| u64::from(h.type_record_bytes.get()));
                let all = old + m.records.len() as u64;
                if all > merge::MOST_RECORD_BYTES {
                    UpdateFailed::TooLarge(msf::TooLarge(format!(
                        "its type records would be {all} bytes, more than the {} a stream holds",
                        merge::MOST_RECORD_BYTES
                    )))
                } else {
                    "the last PDB's type streams aren't ones this writes"
                        .to_owned()
                        .into()
                }
            },
        )
    };
    let (tpi_head, tpi_tail, tpi_keep) = appended(&tpi_old, &tpi_index, &parts.merged.types)?;
    let (ipi_head, ipi_tail, ipi_keep) = appended(&ipi_old, &ipi_index, &parts.merged.ids)?;
    parts.tpi = (tpi_head, Vec::new());
    parts.ipi = (ipi_head, Vec::new());
    lap("the type streams appended");
    let pieces = parts.pieces();
    let streams: Vec<msf::NewStream<'_>> = pieces
        .into_iter()
        .enumerate()
        .map(|(i, p)| match i {
            stream::OLD_DIRECTORY => msf::NewStream::Fresh(Vec::new()),
            stream::TPI => msf::NewStream::Append {
                old: n32(stream::TPI),
                head: &parts.tpi.0,
                tail: vec![&parts.merged.types.records],
            },
            stream::IPI => msf::NewStream::Append {
                old: n32(stream::IPI),
                head: &parts.ipi.0,
                tail: vec![&parts.merged.ids.records],
            },
            stream::TPI_HASH => msf::NewStream::Splice {
                old: tpi_hash_old,
                head: &[],
                keep: tpi_keep,
                tail: vec![&tpi_tail],
            },
            stream::IPI_HASH => msf::NewStream::Splice {
                old: ipi_hash_old,
                head: &[],
                keep: ipi_keep,
                tail: vec![&ipi_tail],
            },
            // (The globals and publics as changes to the last PDB's.)
            stream::GLOBALS if let Some(u) = &gsi_update => msf::NewStream::Replace {
                old: n32(stream::GLOBALS),
                pieces: vec![&u.globals],
            },
            stream::PUBLICS if let Some(u) = &gsi_update => match &u.publics {
                Some(p) => msf::NewStream::Fresh(vec![p]),
                None => msf::NewStream::Keep(n32(stream::PUBLICS)),
            },
            stream::RECORDS if let Some(u) = &gsi_update => msf::NewStream::Edit {
                old: n32(stream::RECORDS),
                edits: u
                    .record_edits
                    .iter()
                    .map(|(at, b)| (*at as usize, b.as_slice()))
                    .collect(),
                tail: vec![&u.records],
            },
            i if i >= stream::FIRST_MODULE => match kept.get(i - stream::FIRST_MODULE) {
                Some(&Some(o)) => msf::NewStream::Keep(o),
                _ => msf::NewStream::Fresh(p),
            },
            // (The others the last PDB had, made again whole: their blocks
            // that haven't changed kept, the DBI's mostly.)
            i if i < old_streams => msf::NewStream::Replace {
                old: n32(i),
                pieces: p,
            },
            _ => msf::NewStream::Fresh(p),
        })
        .collect();
    let u = msf::Update::new(old, &streams)?;
    lap("the MSF's update planned");
    let writes = u.writes();
    let len = u.len();
    drop(u);
    lap("its writes made");
    let gsi = gsi_update.is_none().then(|| GsiLayout {
        publics_bytes: n32(parts.gsi.records.len()),
        offsets: std::mem::take(&mut parts.gsi.offsets),
        globals: std::mem::take(&mut parts.globals),
    });
    Ok(Updated {
        writes,
        len,
        guid,
        age,
        gsi,
    })
}

/// The type streams written ahead, if they were ([`Ahead::write_types`]):
/// the TPI's place and its hash stream, then the IPI's.
type TypesPlaced = Option<(msf::Placed, Vec<u8>, msf::Placed, Vec<u8>)>;

/// The streams `input` makes, the info stream's GUID `guid`; the GSI's
/// only if `gsi` (else empty); the type streams' places and hash streams
/// if they were written ahead (`types`).
fn parts_of(
    input: Input,
    guid: &[u8; 16],
    gsi: bool,
    types: TypesPlaced,
) -> Result<Parts, msf::TooLarge> {
    let Input {
        machine,
        age,
        signature,
        stripped,
        merged,
        modules,
        contribs,
        sections,
        section_headers,
        publics,
        gsi_built,
        globals,
        names,
        ec_names,
        new_fpo,
        debug_streams,
        named_streams,
        gsi_update: _,
        file_info,
        ahead: _,
    } = input;
    // (Their headers and records written already, if they were: their
    // hash streams kept.)
    let types_placed = types.as_ref().map(|t| (t.0, t.2));
    let (tpi, ipi) = match types {
        Some((_, tpi_hash, _, ipi_hash)) => ((Vec::new(), tpi_hash), (Vec::new(), ipi_hash)),
        None => turbonop_par::join(
            || {
                streams::tpi_streams(
                    merged.types.records.len(),
                    &merged.types.offsets,
                    &merged.types.hashes,
                    n16(stream::TPI_HASH),
                )
            },
            || {
                streams::tpi_streams(
                    merged.ids.records.len(),
                    &merged.ids.offsets,
                    &merged.ids.hashes,
                    n16(stream::IPI_HASH),
                )
            },
        ),
    };
    let mut lap = laps("  write");
    lap("tpi");
    let gsi = if gsi {
        match gsi_built {
            Some(built) => built,
            None => gsi::build(publics, &globals),
        }
    } else {
        gsi::Built::default()
    };
    lap("gsi");
    // (Each module's stream and each debug stream numbered in 16 bits, the
    // last number, SN_NIL, none.)
    let streams = (modules.iter().filter(|(_, s)| s.is_some()).count())
        .saturating_add(stream::FIRST_MODULE)
        .saturating_add(debug_streams.len());
    if streams > usize::from(SN_NIL) {
        return Err(msf::TooLarge(format!(
            "{streams} streams, of modules and debug data, where a PDB numbers at most {SN_NIL}"
        )));
    }
    let mut infos = Vec::with_capacity(modules.len());
    let mut module_streams = Vec::new();
    let mut placed = vec![None; stream::FIRST_MODULE];
    if let Some((t, i)) = types_placed {
        placed[stream::TPI] = Some(t);
        placed[stream::IPI] = Some(i);
    }
    for (mut info, s) in modules {
        if let Some(s) = s {
            info.stream = Some(n16(stream::FIRST_MODULE + module_streams.len()));
            placed.push(match &s {
                StreamBytes::Placed(p) => Some(*p),
                StreamBytes::Bytes(_) => None,
            });
            module_streams.push(s);
        }
        infos.push(info);
    }
    let mut debug = [SN_NIL; dbi::debug_stream::COUNT];
    debug[dbi::debug_stream::SECTION_HEADERS] = n16(stream::SECTION_HEADERS);
    if !new_fpo.is_empty() {
        debug[dbi::debug_stream::NEW_FPO] = n16(stream::NEW_FPO);
    }
    let first_debug = stream::FIRST_MODULE + module_streams.len();
    let mut debug_streams: Vec<Vec<u8>> = debug_streams
        .into_iter()
        .enumerate()
        .map(|(k, (slot, bytes))| {
            debug[slot] = n16(first_debug + k);
            bytes
        })
        .collect();
    // (The named ones after them, in the info stream's map with `/names`.)
    let mut named = vec![("/names".to_owned(), u32::from(n16(stream::NAMES)))];
    for (name, bytes) in named_streams {
        named.push((name, crate::n32(first_debug + debug_streams.len())));
        debug_streams.push(bytes);
    }
    let dbi = dbi::dbi_stream(
        dbi::Header {
            age,
            machine,
            globals: n16(stream::GLOBALS),
            publics: n16(stream::PUBLICS),
            records: n16(stream::RECORDS),
            stripped,
        },
        &infos,
        &contribs,
        &sections,
        &ec_names,
        &debug,
        file_info.as_ref(),
    );
    let names = names.serialize();
    let info = streams::info_stream(
        signature,
        age,
        guid,
        &named
            .iter()
            .map(|(n, s)| (n.as_str(), *s))
            .collect::<Vec<_>>(),
    );
    lap("dbi, names, info");
    Ok(Parts {
        info,
        placed,
        tpi,
        ipi,
        merged,
        dbi,
        names,
        gsi,
        globals,
        section_headers,
        new_fpo,
        module_streams,
        debug_streams,
    })
}

/// [`content_guid`] of a file of `len` bytes in `views` ((offset, bytes),
/// covering it): each unit ([`GUID_UNIT`]) hashed where it lies, or gathered if it
/// crosses views.
fn content_guid_of(len: usize, views: &[(usize, &mut [u8])]) -> [u8; 16] {
    // (The views by offset, to find each unit's.)
    let mut sorted: Vec<(usize, &[u8])> = views.iter().map(|(o, v)| (*o, &v[..])).collect();
    sorted.sort_unstable_by_key(|&(o, _)| o);
    let unit = |i: usize| -> std::borrow::Cow<'_, [u8]> {
        let (from, to) = (i * GUID_UNIT, len.min((i + 1) * GUID_UNIT));
        let k = sorted.partition_point(|&(o, _)| o <= from);
        if let Some(&(o, v)) = k.checked_sub(1).and_then(|k| sorted.get(k))
            && to <= o + v.len()
        {
            return std::borrow::Cow::Borrowed(&v[from - o..to - o]);
        }
        let mut out = vec![0u8; to - from];
        for (o, v) in views {
            let (a, b) = (from.max(*o), to.min(*o + v.len()));
            if a < b {
                out[a - from..b - from].copy_from_slice(&v[a - o..b - o]);
            }
        }
        std::borrow::Cow::Owned(out)
    };
    guid_of_units(len.div_ceil(GUID_UNIT), |i| unit_hash(i, &unit(i)))
}

/// The unit [`content_guid`] hashes ([`unit_hash`]): 4 KB, of which every
/// block size a PDB written ahead has is a multiple, so that each block
/// is hashed as it is written, wherever and whenever that is.
pub const GUID_UNIT: usize = 4096;

/// The size of [`Written::filler`]'s parts (1 MB, a multiple of every
/// block size).
pub const PART: usize = 1 << 20;

/// A PDB's bytes, by [`PART`]s ([`Written::filler`]).
pub struct Filler<'a> {
    plan: &'a msf::Plan,
    pieces: Vec<msf::Pieces<'a>>,
    starts: Vec<Vec<usize>>,
    /// The GUID and its places, if known.
    guid: Option<([u8; 16], [usize; 16])>,
}

impl Filler<'_> {
    /// How many parts the file has.
    pub fn parts(&self) -> usize {
        self.plan.size().div_ceil(PART)
    }

    /// Part `i`'s length.
    pub fn part_len(&self, i: usize) -> usize {
        PART.min(self.plan.size() - i * PART)
    }

    /// Writes part `i`'s bytes into `dst` (its [`Filler::part_len`]
    /// bytes): every byte; the GUID's in place if it is known.
    pub fn fill(&self, i: usize, dst: &mut [u8]) {
        let at = i * PART;
        self.plan.fill(&self.pieces, &self.starts, at, dst);
        if let Some((guid, places)) = &self.guid {
            put_guid(guid, places, at, dst);
        }
    }
}

/// Puts the bytes of `guid` that are at `places` in the file into `dst`,
/// the file's bytes from `at`: those of them it holds.
fn put_guid(guid: &[u8; 16], places: &[usize; 16], at: usize, dst: &mut [u8]) {
    for (&place, &byte) in places.iter().zip(guid) {
        if (at..at + dst.len()).contains(&place) {
            dst[place - at] = byte;
        }
    }
}

/// A GUID from `bytes` (a 128-bit hash of them, in parallel chunks, with
/// the version and variant bits of a version 4 GUID).
pub fn content_guid(bytes: &[u8]) -> [u8; 16] {
    guid_of_units(bytes.len().div_ceil(GUID_UNIT), |i| {
        unit_hash(
            i,
            &bytes[i * GUID_UNIT..bytes.len().min((i + 1) * GUID_UNIT)],
        )
    })
}

/// The hash of [`content_guid`]'s unit `unit` ([`GUID_UNIT`] bytes, the
/// last shorter), `bytes`: also of each unit of a [`Filler`]'s parts
/// (filled before the GUID is known), for [`Written::set_content_guid`].
pub fn unit_hash(unit: usize, bytes: &[u8]) -> u64 {
    let mut h = UNIT_SEED ^ unit as u64;
    let (words, rest) = bytes.as_chunks::<8>();
    for w in words {
        let p = u128::from(h ^ u64::from_le_bytes(*w)) * u128::from(UNIT_MULTIPLIER);
        h = low_half(p) ^ high_half(p);
    }
    for &b in rest {
        h = (h ^ u64::from(b)).wrapping_mul(FNV_PRIME);
    }
    h
}

/// [`unit_hash`]'s first value (before the unit's number is mixed in):
/// the fraction of pi's first 64 bits, a constant with nothing up its
/// sleeve.
const UNIT_SEED: u64 = 0x243F_6A88_85A3_08D3;

/// [`unit_hash`]'s multiplier for each 8 bytes: 2^64 over the golden
/// ratio.
const UNIT_MULTIPLIER: u64 = 0x9E37_79B9_7F4A_7C15;

/// [`unit_hash`]'s multiplier for each byte past the last 8: FNV-1a's
/// 64-bit prime.
const FNV_PRIME: u64 = 0x100_0000_01B3;

/// [`guid_of_units`]' two lanes' first values: pi's fraction's next 128
/// bits.
const GUID_SEEDS: [u64; 2] = [0x1319_8A2E_0370_7344, 0xA409_3822_299F_31D0];

/// [`guid_of_units`]' two lanes' multipliers (xxHash64's second and
/// third primes).
const GUID_MULTIPLIERS: [u64; 2] = [0xC2B2_AE3D_27D4_EB4F, 0x1656_67B1_9E37_79F9];

/// A version 4 GUID's version (the high nibble of its 8th byte, the high
/// byte of `Data3` little-endian) and variant (the high two bits of its 9th
/// byte): (the byte, the bits kept, the bits set).
const GUID_VERSION: (usize, u8, u8) = (7, 0x0F, 0x40);
const GUID_VARIANT: (usize, u8, u8) = (8, 0x3F, 0x80);

/// The GUID of `n` units, each hashed (`hash`) on every core.
fn guid_of_units(n: usize, hash: impl Fn(usize) -> u64 + Sync) -> [u8; 16] {
    let parts: Vec<u64> = turbonop_par::map_range(n, 1, hash);
    let [mut a, mut b] = GUID_SEEDS;
    for p in parts {
        let x = u128::from(a ^ p) * u128::from(GUID_MULTIPLIERS[0]);
        a = low_half(x) ^ high_half(x);
        let y = u128::from(b ^ p.rotate_left(31)) * u128::from(GUID_MULTIPLIERS[1]);
        b = low_half(y) ^ high_half(y);
    }
    let mut g = [0u8; 16];
    g[..8].copy_from_slice(&a.to_le_bytes());
    g[8..].copy_from_slice(&b.to_le_bytes());
    for (at, kept, set) in [GUID_VERSION, GUID_VARIANT] {
        g[at] = (g[at] & kept) | set;
    }
    g
}

/// An offset in a stream as a `u32` field has it: `u32::MAX` for one at 4
/// GB or past, in a stream that is then too long for a PDB (refused when
/// its file is planned: [`msf::Plan`], [`msf::Update`]), not a panic.
pub(crate) fn stream_offset(at: usize) -> u32 {
    u32::try_from(at).unwrap_or(u32::MAX)
}

/// `n` as a `u32` (a stream's records are under 4 GB).
pub(crate) fn n32(n: usize) -> u32 {
    u32::try_from(n).expect("under 4 GB")
}

/// The low 64 bits of `x` (a product's half, folded).
pub(crate) fn low_half(x: u128) -> u64 {
    u64::try_from(x & u128::from(u64::MAX)).expect("masked")
}

/// The high 64 bits of `x`.
pub(crate) fn high_half(x: u128) -> u64 {
    u64::try_from(x >> 64).expect("shifted")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A symbol record's offset past 4 GB is `u32::MAX`, not a panic; its
    /// stream, so long, is too long for a file ([`msf::Plan`]).
    #[test]
    fn an_offset_past_4_gb_is_saturated() {
        assert_eq!(stream_offset(0x1234), 0x1234);
        assert_eq!(stream_offset(u32::MAX as usize), u32::MAX);
        assert_eq!(stream_offset(5 << 30), u32::MAX);
        assert!(msf::Plan::new(&[0, 5 << 30], 32768).is_err());
    }

    /// The GUID of a file in views is the file's, however the views split
    /// it (along the hashed parts or across them).
    #[test]
    fn content_guid_of_views_is_the_files() {
        let file: Vec<u8> = (0..(3 << 20) + 12_345u32)
            .map(|i| i.wrapping_mul(2_654_435_761).to_le_bytes()[2])
            .collect();
        let whole = content_guid(&file);
        for cut in [8 << 20, 1 << 20, 700_000, 4096] {
            let mut copy = file.clone();
            let mut views: Vec<(usize, &mut [u8])> = copy
                .chunks_mut(cut)
                .enumerate()
                .map(|(i, c)| (i * cut, c))
                .collect();
            assert_eq!(content_guid_of(file.len(), &views), whole, "views of {cut}");
            views.reverse();
            assert_eq!(
                content_guid_of(file.len(), &views),
                whole,
                "reversed, {cut}"
            );
        }
    }
}
