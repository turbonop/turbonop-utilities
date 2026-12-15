//! The link's busiest stretch: the layout, then the image, the PDB, the map's
//! body, and the incremental state, all made at once. What overlaps what is
//! [`Making::all`]'s to say; each task is a function of its own.

use super::{Laps, Outcome, checks, codeview_guid_at};
use crate::diagnostic::Diagnostic;
use crate::exports::ExportTable;
use crate::identity::{ContributionId, LinkId};
use crate::ilk::{Ilk, kind};
use crate::incremental::{self, GsiState, Hashes, PdbKey, References, SymbolPlace};
use crate::index::{ChunkId, FileId, GlobalId, List, Place};
use crate::layout::Layout;
use crate::output::{Held, HeldFile};
use crate::pdb::BuiltPdb;
use crate::pdb::types::TypeWork;
use crate::resolve::Resolved;
use crate::write::{Image, MapBody};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

/// Whether a relink copies its unchanged modules' streams (and globals)
/// from the last PDB (see `crate::pdb::types`).
const COPY_MODULES: bool = true;

/// What a link makes its files of.
pub(super) struct Making<'a> {
    pub resolved: &'a Resolved,
    /// The image's path, and its PDB's.
    pub path: &'a Path,
    pub pdb_path: &'a Path,
    /// The incremental layout's state: its one file, `<out>.ilk`, mapped.
    pub ilk: Option<&'a Arc<Ilk>>,
    /// When the link began: an input written since can't be trusted by its
    /// stamp alone.
    pub started: std::time::SystemTime,
    /// The link's identity, for its side files.
    pub link: LinkId,
}

/// What the layout is made of, beside the resolved inputs.
pub(super) struct LayoutInputs {
    pub roots: Vec<GlobalId>,
    pub exports: Option<ExportTable>,
    pub resources: Option<crate::resources::Rsrc>,
    pub order: super::layout_inputs::Order,
    pub merges: crate::merge::Plan,
}

/// The files' contents, before any but the image's temporary is written.
pub(super) struct Made {
    pub layout: Layout,
    pub image: MadeImage,
    /// The PDB, or what is wrong with it; none without `/DEBUG`.
    pub pdb: Option<Result<BuiltPdb, Vec<Diagnostic>>>,
    /// In the incremental layout, the state for the next link.
    pub state: Option<MadeState>,
    /// The map's, if there is to be one, but for its header.
    pub map_body: Option<MapBody>,
    /// The map written (but for its header) to its temporary, if it could
    /// be.
    pub map_file: Option<HeldFile>,
    /// An object whose `.pdata` entries are out of order: LNK1223.
    pub unordered: Option<FileId>,
}

/// The image's bytes: all of them, or with `held`, which is the image
/// written already, its headers' start alone.
pub(super) struct MadeImage {
    pub bytes: Vec<u8>,
    /// What is wrong with it, or may be.
    pub problems: Vec<Diagnostic>,
    pub held: Option<Held>,
}

impl MadeImage {
    /// Puts `new` at `at`: in its bytes, or its held pages.
    pub(super) fn put(&mut self, at: usize, new: &[u8]) {
        match &mut self.held {
            Some(held) => held.patch(at, new),
            None => self.bytes[at..at + new.len()].copy_from_slice(new),
        }
    }

    /// The GUID at `at`, of either.
    pub(super) fn guid(&mut self, at: usize) -> [u8; 16] {
        let mut guid = [0u8; 16];
        match &mut self.held {
            Some(held) => guid.copy_from_slice(&held.read(at..at + 16)),
            None => guid.copy_from_slice(&self.bytes[at..at + 16]),
        }
        guid
    }
}

/// The state encoded, and whether the symbol table and the references beside
/// it were saved.
pub(super) struct MadeState {
    pub encoded: Vec<u8>,
    pub saved: Result<(), String>,
}

/// The chunks' identities, and the objects' hashes, if there are any.
type Identities = (List<ChunkId, ContributionId>, Hashes);

/// The last link's GSI state, being read.
type GsiAhead = turbonop_par::Aside<'static, Option<(PdbKey, GsiState)>>;

impl Making<'_> {
    /// Lays the image out and makes the files. `Err`: what ends the link once
    /// the layout is known, if it isn't in `out` already.
    pub(super) fn all(
        &self,
        inputs: LayoutInputs,
        pdb_sources: Vec<crate::pdb_sources::SourceFile>,
        laps: &mut Laps,
        out: &mut Outcome,
    ) -> super::Stage<Made> {
        let &Making {
            resolved,
            path,
            pdb_path,
            ilk,
            ..
        } = self;
        let LayoutInputs {
            roots,
            exports,
            resources,
            order,
            merges,
        } = inputs;
        let debug = resolved.config.debug != crate::config::Debug::None;
        // (The last GSI state, read while the image is laid out.)
        let gsi_ahead = ilk.filter(|_| debug && pdb_path.is_file()).map(|f| {
            let (p, side) = (pdb_path.to_owned(), f.side(kind::GSI));
            turbonop_par::aside(move || incremental::load_gsi_beside(&p, &side))
        });
        // The PDB's types begun at once, while the image is laid out (they
        // need only the inputs); then the image and the PDB, at once.
        // (The incremental layout's last PDB, if there is one; with the last
        // link's state, a relink: its types begun once it is pinned, knowing
        // which modules are copied, and so which objects take no part.)
        let last_pdb = resolved
            .config
            .incremental_layout()
            .then_some(pdb_path)
            .filter(|p| p.is_file())
            // (One of another `/PDBPAGESIZE` is written anew.)
            .filter(|p| pdb_page_size(p) == Some(resolved.config.pdb_page_size));
        let relink = last_pdb.is_some() && ilk.is_some_and(|f| f.has(kind::STATE));
        std::thread::scope(|scope| {
            let begin_types = |copied: List<FileId, bool>| {
                turbonop_par::aside_in(scope, move || {
                    crate::pdb::types::types(resolved, last_pdb, &copied, ilk)
                })
            };
            let mut types = (debug && !relink).then(|| begin_types(List::default()));
            let pdb_name = debug.then(|| crate::pdb::image_pdb_name(resolved, pdb_path));
            let mut layout = crate::layout::layout(
                resolved,
                &roots,
                exports,
                resources,
                &order,
                &merges,
                pdb_name.unwrap_or_default(),
            );
            super::stop_at(crate::base_address::impossible(&layout), out)?;
            // (The incremental layout: pinned to the last link's, if it can be.)
            let identities: Option<Identities> = ilk.map(|f| {
                let prepared =
                    incremental::prepare(resolved, &mut layout, &f.side(kind::STATE), self.started);
                if let Some(m) = &prepared.message {
                    crate::tell(m);
                }
                if debug && relink {
                    // (The modules the same as the last link's copied, their
                    // objects left out of the merge. Not for a repro case, which
                    // needs every type server the objects name.)
                    let copies = COPY_MODULES && resolved.config.found.reads.is_none();
                    types = Some(begin_types(if copies {
                        prepared.unchanged
                    } else {
                        List::default()
                    }));
                }
                (prepared.ids, prepared.hashes)
            });
            laps.lap("layout", out);
            let relocations = Image::new(resolved, &layout).base_relocations();
            layout.base_relocations_room = relocations.room;
            layout.add_base_relocations(relocations.blocks);
            super::stop_at(crate::base_address::impossible(&layout), out)?;
            checks::after_layout(resolved, &layout, &merges, path, out)?;
            laps.lap("base relocations", out);
            let image = Image::new(resolved, &layout);
            // At once: the map's body (which needs only the layout: its header
            // waits for the image, whose /Brepro stamp is its hash); whether
            // the objects' function tables are in order; the image; the state
            // for the next link (written last, once they are); and the PDB,
            // once its types are done.
            let ((map, unordered), ((made_image, state), pdb)) = turbonop_par::join(
                || turbonop_par::join(|| self.map(&image), || image.unordered_function_table()),
                || {
                    turbonop_par::join(
                        || {
                            turbonop_par::join(
                                || self.image(&layout, &image),
                                || identities.map(|ids| self.state(&layout, &image, ids)),
                            )
                        },
                        || {
                            types.map(|t| {
                                let waited = Instant::now();
                                let mut work =
                                    t.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
                                work.sources = pdb_sources;
                                self.timed("pdb: waited for the types", waited);
                                self.pdb(&layout, &image, work, gsi_ahead)
                            })
                        },
                    )
                },
            );
            let (map_body, map_file) = match map {
                Some((body, file)) => (Some(body), file),
                None => (None, None),
            };
            Ok(Made {
                layout,
                image: made_image,
                pdb,
                state,
                map_body,
                map_file,
                unordered,
            })
        })
    }

    /// The map's body, if there is to be a map, and the map written but for
    /// its header (which waits for the image's time stamp) to its
    /// temporary, if it could be.
    fn map(&self, image: &Image<'_>) -> Option<(MapBody, Option<HeldFile>)> {
        let config = &self.resolved.config;
        let map_path = map_path(config, self.path)?;
        let body = image.map_body(self.path);
        let started = Instant::now();
        let held = HeldFile::write(&map_path, image.map_header_len(self.path), body.parts());
        self.timed("turbonop-link:   map written (but its header)", started);
        Some((body, held.ok()))
    }

    /// The image's bytes, and if nothing is wrong with them, written to its
    /// temporary.
    fn image(&self, layout: &Layout, image: &Image<'_>) -> MadeImage {
        let started = Instant::now();
        let (bytes, problems) = image.write(self.resolved.entry);
        self.timed("turbonop-link:   image written (in memory)", started);
        let (bytes, held) = if problems.is_empty() {
            hold_image(self.resolved, layout, self.path, bytes)
        } else {
            (bytes, None)
        };
        if held.is_some() {
            self.timed("turbonop-link:   image written (to its temporary)", started);
        }
        MadeImage {
            bytes,
            problems,
            held,
        }
    }

    /// The state for the next link. (Two at once: the state, made and
    /// encoded; and the symbol table and the references, made and written.)
    fn state(&self, layout: &Layout, image: &Image<'_>, ids: Identities) -> MadeState {
        let (ids, hashes) = ids;
        let (encoded, saved) = turbonop_par::join(
            || {
                let at = Instant::now();
                let mut state =
                    incremental::state(self.resolved, layout, &ids, hashes, self.started);
                state.link = self.link;
                self.timed("turbonop-link:   incremental, the state made", at);
                let at = Instant::now();
                let encoded = incremental::encode(&state);
                self.timed("turbonop-link:   incremental, the state encoded", at);
                encoded
            },
            || self.symbols_and_references(image),
        );
        MadeState { encoded, saved }
    }

    /// Every global's place and what each object refers to, for a patch (the
    /// references for one whose references change). Written now, while the PDB
    /// is made: into the `.ilk`'s fresh pages, committed with the rest at
    /// the end; until then the last link's are read.
    fn symbols_and_references(&self, image: &Image<'_>) -> Result<(), String> {
        let at = Instant::now();
        let globals = &self.resolved.globals;
        let places: Vec<(&'static [u8], SymbolPlace)> =
            turbonop_par::map_range(globals.len(), 4096, |g| {
                let g = GlobalId::new(g);
                let (target, stub) = image.global_place(g);
                (globals[g].name, SymbolPlace { target, stub })
            });
        let (relocator, stubs) = image.relocator();
        let refs = References::of(self.resolved, self.link);
        self.timed(
            "turbonop-link:   incremental, the globals' places and the references made",
            at,
        );
        let at = Instant::now();
        let saved = self.ilk.map_or(Ok(()), |f| {
            let save_symbols = || {
                incremental::save_syms(
                    &f.side(kind::SYMBOLS),
                    self.link,
                    relocator.base,
                    relocator.tls,
                    stubs,
                    &places,
                )?;
                f.side(kind::ALIASES).write(&[])?;
                incremental::add_aliases(&f.side(kind::ALIASES), &image.aliases())
            };
            let (symbols, references) = turbonop_par::join(
                || save_symbols().map_err(|e| format!("turbonop-link: the symbol table: {e}")),
                || {
                    incremental::save_references(&f.side(kind::REFERENCES), &refs)
                        .map_err(|e| format!("turbonop-link: the references: {e}"))
                },
            );
            symbols.and(references)
        });
        self.timed(
            "turbonop-link:   incremental, the symbol table and references saved",
            at,
        );
        saved
    }

    /// The PDB, of its types.
    fn pdb(
        &self,
        layout: &Layout,
        image: &Image<'_>,
        work: TypeWork,
        gsi_ahead: Option<GsiAhead>,
    ) -> Result<BuiltPdb, Vec<Diagnostic>> {
        let ahead = gsi_ahead.and_then(|h| h.join().ok()).flatten();
        crate::pdb::build(
            self.resolved,
            layout,
            image,
            self.pdb_path,
            work,
            ahead,
            self.ilk,
        )
    }

    /// With `/TIME+`, says how long ago `since` was.
    fn timed(&self, what: &str, since: Instant) {
        if self.resolved.config.time_detail {
            let taken = since.elapsed().as_secs_f64() * 1000.0;
            crate::tell(&format!("{what}: {taken:.1} ms"));
        }
    }
}

/// A plain link's image (not the incremental layout's, which writes only
/// the pages that changed, and checks a patch against its bytes) written
/// at once, as it is made, while the PDB is still being made, and its
/// bytes freed: chrome.dll's 473 MB otherwise waited, held, for the PDB.
/// Its headers' start kept (the map's header reads its time stamp); and, to
/// be changed once the PDB is written, its PDB's GUID and age (see
/// [`crate::output::Held`]). If it can't be written so, its bytes as they were.
fn hold_image(
    resolved: &Resolved,
    layout: &Layout,
    path: &Path,
    bytes: Vec<u8>,
) -> (Vec<u8>, Option<Held>) {
    if resolved.config.incremental_layout() {
        return (bytes, None);
    }
    let keep = codeview_guid_at(layout).map(|at| at..at + 20);
    match Held::write(path, &bytes, keep, resolved.config.needs_checksum()) {
        Ok(held) => {
            // (To the PE header's checksum, past its time stamp.)
            let headers = crate::checksum::checksum_offset(&bytes) + 4;
            (bytes[..headers].to_vec(), Some(held))
        }
        Err(_) => (bytes, None),
    }
}

/// The block size an MSF (a PDB) at `path` gives in its header (after the
/// 32-byte magic), if it can be read.
fn pdb_page_size(path: &Path) -> Option<u32> {
    use std::io::Read;
    let mut header = [0u8; 36];
    std::fs::File::open(path)
        .ok()?
        .read_exact(&mut header)
        .ok()?;
    turbonop_core::u32_le_at(&header, 32)
}

/// Where the map goes (`/MAP`'s file, else the image's name, `path`, as a
/// `.map`), if there is to be one.
pub(super) fn map_path(config: &crate::config::Config, path: &Path) -> Option<PathBuf> {
    let map = config.map.as_ref()?;
    Some(map.clone().unwrap_or_else(|| path.with_extension("map")))
}
