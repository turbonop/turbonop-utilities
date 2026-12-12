//! Writing PDBs, as a linker does: the MSF container ([`msf`]), the info,
//! TPI and IPI streams and the `/names` table ([`streams`]), the DBI
//! stream ([`dbi`]), the globals and publics ([`gsi`]), module streams
//! ([`module`]), and merging CodeView types from many objects on every
//! core ([`merge`]). [`write`] puts it all in a file; [`msf::Update`]
//! turns an existing file into another in place, writing only what
//! changed (an incremental link's).
//!
//! The PDB's GUID is a hash of its contents (with the GUID zeroed), so
//! the same inputs give the same file; the image's debug directory is
//! given the same GUID.

#[cfg(test)]
use turbonop_global_alloc as _;

pub mod dbi;
pub mod ghash;
pub mod gsi;
pub mod merge;
pub mod module;
pub mod msf;
pub mod streams;

pub use streams::StringTable;

/// Everything a PDB holds, from the linker.
pub struct Input {
    /// The machine (`IMAGE_FILE_MACHINE_*`).
    pub machine: u16,
    /// The age (1 for a new PDB).
    pub age: u32,
    /// The signature (the image's time stamp).
    pub signature: u32,
    /// The types (TPI) and ids (IPI).
    pub merged: merge::Merged,
    /// The modules, each with its stream (if it has one).
    pub modules: Vec<(dbi::ModuleInfo, Option<Vec<u8>>)>,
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
}

/// An update's globals and publics: records appended to the last PDB's
/// symbol record stream (the old records stay where they are, those no
/// table refers to any more dead), the globals' new hash stream, and the
/// publics' new stream (`None`: the last one's kept, its records too).
pub struct GsiUpdate {
    pub records: Vec<u8>,
    /// Records rewritten in place in the symbol record stream (offset,
    /// bytes; sorted, apart): moved publics', say.
    pub record_edits: Vec<(u32, Vec<u8>)>,
    pub globals: Vec<u8>,
    pub publics: Option<Vec<u8>>,
}

/// A PDB, ready to be written: its streams and where each block of the
/// file goes. It is written straight into its place ([`Written::write_into`],
/// a mapping of the output, say), never built whole in memory first.
pub struct Written {
    parts: Parts,
    plan: msf::Plan,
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
    tpi: (Vec<u8>, Vec<u8>),
    ipi: (Vec<u8>, Vec<u8>),
    merged: merge::Merged,
    dbi: Vec<u8>,
    names: Vec<u8>,
    gsi: gsi::Built,
    globals: Vec<Vec<u8>>,
    section_headers: Vec<u8>,
    new_fpo: Vec<u8>,
    module_streams: Vec<Vec<u8>>,
    debug_streams: Vec<Vec<u8>>,
}

impl Parts {
    /// Each stream, in pieces (the type and id records after their
    /// headers, and the globals' records after the publics', in place: not
    /// copied together).
    fn pieces(&self) -> Vec<msf::Pieces<'_>> {
        let mut list: Vec<msf::Pieces<'_>> =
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
        list.extend(self.module_streams.iter().map(|s| vec![s.as_slice()]));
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
}

impl Written {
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
                for (i, part) in dst.chunks_mut(1 << 20).enumerate() {
                    plan.fill(&pieces, &starts, *at + (i << 20), part);
                }
            }
        });
        drop(pieces);
        if !self.given {
            self.guid = content_guid_of(self.len(), views);
        }
        for (&at, b) in self.guid_at.iter().zip(self.guid) {
            if let Some((o, v)) = views
                .iter_mut()
                .find(|(o, v)| (*o..*o + v.len()).contains(&at))
            {
                v[at - *o] = b;
            }
        }
    }

    /// The file's bytes part by part ([`PART`] bytes each, the last
    /// shorter), for a writer that fills a buffer of its own for each part
    /// and writes it (unbuffered, say): see [`Filler`]. The GUID is in
    /// place if it was given; else, once each part is hashed
    /// ([`part_hash`]), [`Written::set_content_guid`] gives it, and the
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

    /// The content's GUID, from each part's [`part_hash`], in order: the
    /// PDB's from now on (as [`Written::write_into`] gives it). Returns the
    /// parts it is in (to fill and write again).
    pub fn set_content_guid(&mut self, part_hashes: &[u64]) -> Vec<usize> {
        self.guid = guid_of_parts(part_hashes.len(), |i| part_hashes[i]);
        self.given = true;
        let mut parts: Vec<usize> = self.guid_at.iter().map(|&at| at / PART).collect();
        parts.dedup();
        parts
    }

    /// The file, built in memory.
    pub fn to_vec(&mut self) -> Vec<u8> {
        let mut file = vec![0u8; self.len()];
        let mut parts: Vec<(usize, &mut [u8])> = file
            .chunks_mut(8 << 20)
            .enumerate()
            .map(|(i, c)| (i * (8 << 20), c))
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

/// Fixed streams' numbers.
mod stream {
    pub const INFO: usize = 1;
    pub const NAMES: usize = 5;
    pub const TPI_HASH: usize = 6;
    pub const IPI_HASH: usize = 7;
    pub const GLOBALS: usize = 8;
    pub const PUBLICS: usize = 9;
    pub const RECORDS: usize = 10;
    pub const SECTION_HEADERS: usize = 11;
    pub const NEW_FPO: usize = 12;
    pub const FIRST_MODULE: usize = 13;
}

fn n16(n: usize) -> u16 {
    u16::try_from(n).expect("fewer than 65536 streams")
}

/// Writes the PDB (`block_size` 4096, unless the file needs larger).
pub fn write(input: Input, block_size: u32) -> Result<Written, msf::TooLarge> {
    let age = input.age;
    let parts = parts_of(input, &[0; 16], true);
    let started = std::time::Instant::now();
    let lens: Vec<usize> = parts
        .pieces()
        .iter()
        .map(|p| p.iter().map(|piece| piece.len()).sum())
        .collect();
    let plan = msf::Plan::new(&lens, block_size)?;
    if timing() {
        eprintln!(
            "  write: msf: {:.1} ms",
            started.elapsed().as_secs_f64() * 1000.0
        );
    }
    // The GUID, in the info stream at offset 12 (zero until written).
    let guid_at: [usize; 16] =
        std::array::from_fn(|i| plan.layout().file_offset(stream::INFO, 12 + i));
    Ok(Written {
        parts,
        plan,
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
    pub writes: Vec<msf::Write>,
    pub len: u64,
    pub guid: [u8; 16],
    pub age: u32,
    /// Its globals and publics made afresh (no [`Input::gsi_update`]):
    /// where they landed (see [`GsiLayout`]).
    pub gsi: Option<GsiLayout>,
}

/// Where a GSI made afresh put the global records: each one's offset (see
/// [`Written::global_offsets`]), the publics' records' bytes, and the
/// globals' buffers.
pub struct GsiLayout {
    pub offsets: Vec<u32>,
    pub publics_bytes: u32,
    pub globals: Vec<Vec<u8>>,
}

/// The PDB `input` describes, as an in-place update of the last one (`old`,
/// its file's bytes) that it extends (an incremental relink's): its type
/// and id records appended to the last one's (`input.merged`'s are those
/// after them: see [`merge::Merged::known`]), the modules that `kept` names
/// (by their place among the modules with streams: the last PDB's stream)
/// kept as they are, every other stream new. The GUID is the last one's,
/// the age one more. An error if `old` isn't a PDB this can update.
pub fn update(old: &[u8], mut input: Input, kept: &[Option<u32>]) -> Result<Updated, String> {
    let gsi_update = input.gsi_update.take();
    let timing = timing();
    let mut lap_at = std::time::Instant::now();
    let mut lap = |what: &str| {
        if timing {
            eprintln!(
                "  update: {what}: {:.1} ms",
                lap_at.elapsed().as_secs_f64() * 1000.0
            );
        }
        lap_at = std::time::Instant::now();
    };
    let last = turbonop_pdb::Pdb::parse(old).map_err(|e| e.to_string())?;
    let guid = last.info().guid();
    let msf = turbonop_pdb::Msf::parse(old).map_err(|e| e.to_string())?;
    let old_streams = msf.stream_count().min(stream::FIRST_MODULE);
    // (Of the type streams, only their headers: the records stay where
    // they are.)
    let head = |i: u32| -> Result<Vec<u8>, String> {
        msf.read(i, 0, 56)
            .map(|d| d.to_vec())
            .map_err(|e| e.to_string())
    };
    let tpi_old = head(2)?;
    let ipi_old = head(4)?;
    // (Of the hash streams, only their index offsets: their values stay
    // where they are, the new ones written after them.)
    let index_of = |head: &[u8]| -> Result<(u32, Vec<u8>), String> {
        let u = |at: usize| -> Result<u32, String> {
            head.get(at..at + 4)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                .ok_or_else(|| "a TPI header too short".to_owned())
        };
        let h = head.get(20..22).ok_or("a TPI header too short")?;
        let s = u32::from(u16::from_le_bytes([h[0], h[1]]));
        let index = msf
            .read(s, u64::from(u(40)?), u64::from(u(44)?))
            .map(|d| d.to_vec())
            .map_err(|e| e.to_string())?;
        Ok((s, index))
    };
    lap("the last PDB parsed");
    let ((tpi_hash_old, tpi_index), (ipi_hash_old, ipi_index)) =
        (index_of(&tpi_old)?, index_of(&ipi_old)?);
    lap("the last hash streams' indices read");
    input.age = last.info().age() + 1;
    let age = input.age;
    // (Updated as changes: the tables aren't made afresh, only to be
    // dropped.)
    let mut parts = parts_of(input, &guid, gsi_update.is_none());
    lap("the streams made");
    let appended = |head: &[u8], index: &[u8], m: &merge::Stream| {
        streams::tpi_streams_appended(head, index, &m.records, &m.offsets, &m.hashes)
            .ok_or_else(|| "the last PDB's type streams aren't ones this writes".to_owned())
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
            0 => msf::NewStream::Fresh(Vec::new()),
            2 => msf::NewStream::Append {
                old: 2,
                head: &parts.tpi.0,
                tail: vec![&parts.merged.types.records],
            },
            4 => msf::NewStream::Append {
                old: 4,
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
    let u = msf::Update::new(old, &streams).map_err(|e| e.to_string())?;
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

/// The streams `input` makes, the info stream's GUID `guid`; the GSI's
/// only if `gsi` (else empty).
fn parts_of(input: Input, guid: &[u8; 16], gsi: bool) -> Parts {
    let Input {
        machine,
        age,
        signature,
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
    } = input;
    let (tpi, ipi) = turbonop_par::join(
        || {
            streams::tpi_streams(
                &merged.types.records,
                &merged.types.offsets,
                &merged.types.hashes,
                n16(stream::TPI_HASH),
            )
        },
        || {
            streams::tpi_streams(
                &merged.ids.records,
                &merged.ids.offsets,
                &merged.ids.hashes,
                n16(stream::IPI_HASH),
            )
        },
    );
    let timing = timing();
    let mut last = std::time::Instant::now();
    let mut lap = |what: &str| {
        if timing {
            eprintln!(
                "  write: {what}: {:.1} ms",
                last.elapsed().as_secs_f64() * 1000.0
            );
        }
        last = std::time::Instant::now();
    };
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
    let mut infos = Vec::with_capacity(modules.len());
    let mut module_streams = Vec::new();
    for (mut info, s) in modules {
        if let Some(s) = s {
            info.stream = Some(n16(stream::FIRST_MODULE + module_streams.len()));
            module_streams.push(s);
        }
        infos.push(info);
    }
    let mut debug = [0xFFFFu16; dbi::debug_stream::COUNT];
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
    Parts {
        info,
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
    }
}

/// [`content_guid`] of a file of `len` bytes in `views` ((offset, bytes),
/// covering it): each 1 MB part hashed where it lies, or gathered if it
/// crosses views.
fn content_guid_of(len: usize, views: &[(usize, &mut [u8])]) -> [u8; 16] {
    let part = |i: usize| -> std::borrow::Cow<'_, [u8]> {
        let (from, to) = (i * GUID_CHUNK, len.min((i + 1) * GUID_CHUNK));
        if let Some((o, v)) = views.iter().find(|(o, v)| *o <= from && to <= *o + v.len()) {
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
    guid_of_parts(len.div_ceil(GUID_CHUNK), |i| part_hash(i, &part(i)))
}

/// The part size of [`content_guid`].
const GUID_CHUNK: usize = 1 << 20;

/// The size of [`Written::filler`]'s parts: the content GUID's (1 MB, a
/// multiple of every block size).
pub const PART: usize = GUID_CHUNK;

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
            for (&p, &b) in places.iter().zip(guid) {
                if (at..at + dst.len()).contains(&p) {
                    dst[p - at] = b;
                }
            }
        }
    }
}

/// A GUID from `bytes` (a 128-bit hash of them, in parallel chunks, with
/// the version and variant bits of a version 4 GUID).
pub fn content_guid(bytes: &[u8]) -> [u8; 16] {
    guid_of_parts(bytes.len().div_ceil(GUID_CHUNK), |i| {
        part_hash(
            i,
            &bytes[i * GUID_CHUNK..bytes.len().min((i + 1) * GUID_CHUNK)],
        )
    })
}

/// The hash of [`content_guid`]'s part `i`, `c`; and of a [`Filler`]'s
/// part (filled before the GUID is known), for
/// [`Written::set_content_guid`].
pub fn part_hash(i: usize, c: &[u8]) -> u64 {
    let mut h = 0x243F_6A88_85A3_08D3u64 ^ i as u64;
    let (words, rest) = c.as_chunks::<8>();
    for w in words {
        let p = u128::from(h ^ u64::from_le_bytes(*w)) * 0x9E37_79B9_7F4A_7C15u128;
        h = lo(p) ^ hi(p);
    }
    for &b in rest {
        h = (h ^ u64::from(b)).wrapping_mul(0x100_0000_01B3);
    }
    h
}

/// The GUID of `n` parts, each hashed (`hash`) on every core.
fn guid_of_parts(n: usize, hash: impl Fn(usize) -> u64 + Sync) -> [u8; 16] {
    let parts: Vec<u64> = turbonop_par::map_range(n, 1, hash);
    let mut a = 0x1319_8A2E_0370_7344u64;
    let mut b = 0xA409_3822_299F_31D0u64;
    for p in parts {
        let x = u128::from(a ^ p) * 0xC2B2_AE3D_27D4_EB4Fu128;
        a = lo(x) ^ hi(x);
        let y = u128::from(b ^ p.rotate_left(31)) * 0x1656_67B1_9E37_79F9u128;
        b = lo(y) ^ hi(y);
    }
    let mut g = [0u8; 16];
    g[..8].copy_from_slice(&a.to_le_bytes());
    g[8..].copy_from_slice(&b.to_le_bytes());
    g[7] = (g[7] & 0x0F) | 0x40;
    g[8] = (g[8] & 0x3F) | 0x80;
    g
}

/// `n` as a `u32` (a stream's records are under 4 GB).
pub(crate) fn n32(n: usize) -> u32 {
    u32::try_from(n).expect("under 4 GB")
}

/// The low 64 bits of `x` (a product's half, folded).
pub(crate) fn lo(x: u128) -> u64 {
    u64::try_from(x & u128::from(u64::MAX)).expect("masked")
}

/// The high 64 bits of `x`.
pub(crate) fn hi(x: u128) -> u64 {
    u64::try_from(x >> 64).expect("shifted")
}

#[cfg(test)]
mod tests {
    use super::*;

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
