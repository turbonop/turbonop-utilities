//! The inputs' pieces of the image: each object's sections that stay, the
//! imports' thunks, and the commons.

use super::chunk::{Chunk, ChunkKind};
use super::delay_load::DelayLoaded;
use super::groups::{Discarded, Groups};
use super::live::{Live, kept_section, pdata_function};
use super::section_names::dropped;
use crate::icf::Folds;
use crate::object::{Object, Selection, scn};
use crate::resolve::{Def, FileKind, Resolved};
use turbonop_hash::Map;

/// The characteristics of code.
pub(super) const CODE: u32 = scn::CNT_CODE | scn::MEM_EXECUTE | scn::MEM_READ;

/// The characteristics of `.bss`, which commons go in.
const COMMON_DATA: u32 = scn::CNT_UNINITIALIZED_DATA | scn::MEM_READ | scn::MEM_WRITE;

/// What a common of `size` bytes is aligned to: its size, up to 32 bytes.
fn common_alignment(size: u32) -> u32 {
    size.min(32).next_power_of_two()
}

/// Which of a file's sections the layout takes at a visit.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    /// All of them.
    All,
    /// Code (and what isn't a chunk).
    Code,
    /// What isn't code.
    Rest,
}

/// What becomes of an object's section in the layout.
enum Fate {
    /// A chunk: the section, its alignment, its name's hash; its name,
    /// characteristics and size (read here, on every core, rather than
    /// from each object's section headers as the chunks are made, in
    /// order).
    Chunk {
        s: u32,
        align: u32,
        hash: u32,
        name: &'static [u8],
        characteristics: u32,
        size: u32,
    },
    /// Discarded or folded: its group stays (name, characteristics,
    /// alignment).
    Discarded(&'static [u8], u32, u32),
    /// A /GUARD table not kept: its group is listed, empty.
    EmptyGroup(&'static [u8], u32),
}

/// What becomes of each object's sections, worked out file by file in
/// parallel.
pub(super) struct Fates(Vec<Vec<Fate>>);

impl Fates {
    /// The sections' fates, with those that stay (`live`) and those that
    /// are another's (`folded`).
    pub fn new(r: &Resolved, live: &Live, folded: &Folds) -> Fates {
        Fates(turbonop_par::map_range(r.files.len(), 64, |f| {
            fates_of(r, live, folded, f)
        }))
    }

    /// The sections `/OPT:REF` discarded (every discarded section's fate is
    /// taken once: found on every core, by stretches of the files).
    pub fn discarded(&self, r: &Resolved) -> Discarded {
        const FILES: usize = 256;
        let fates = &self.0;
        let found = turbonop_par::map_range(fates.len().div_ceil(FILES), 1, |k| {
            let mut m = Discarded::default();
            let end = ((k + 1) * FILES).min(fates.len());
            for fate in fates[k * FILES..end].iter().flatten() {
                if let Fate::Discarded(name, characteristics, align) = *fate {
                    m.add(name, characteristics, align);
                }
            }
            m
        });
        let mut discarded = Discarded::default();
        for m in found {
            discarded.extend(m);
        }
        // (A common /OPT:REF discarded is one too: .bss still starts at its
        // alignment.)
        for &g in &r.commons {
            if let Def::Common { size, .. } = r.globals[g as usize].def {
                discarded.add(b".bss", COMMON_DATA, common_alignment(size));
            }
        }
        discarded
    }
}

/// What becomes of file `f`'s sections.
fn fates_of(r: &Resolved, live: &Live, folded: &Folds, f: usize) -> Vec<Fate> {
    let config = &r.config;
    let file = &r.files[f];
    let FileKind::Object { object, .. } = &file.kind else {
        return Vec::new();
    };
    // An import library's own pieces: the tables are built without
    // them.
    if file.idata.is_some() {
        return Vec::new();
    }
    // (Room for each section's: most have one; not grown from none.)
    let mut fates = Vec::with_capacity(object.sections.len());
    for (s, sec) in object.sections.iter().enumerate() {
        let key = (crate::n32(f), crate::n32(s));
        if folded.contains(key.0, key.1) {
            // Folded: its symbols are its leader's (once every file's
            // chunks are known: the leader may come later). Its group
            // stays, as a discarded section's does (all of .text$yd
            // folded into .text$di: an empty .text$yd still on 16
            // bytes).
            fates.push(Fate::Discarded(
                sec.name(object),
                sec.characteristics,
                sec.alignment(),
            ));
            continue;
        }
        if !live.sections[f][s] {
            // /GUARD's tables: no contents, but their group is listed
            // (as link.exe lists it). A COMDAT's other copies count as
            // any discarded section does (an x86 or x64 group starts on
            // 64 bytes when a discarded copy of one of its COMDATs
            // wants 64, the copy kept 1).
            if (kept_section(r, f, s) || sec.comdat.is_some()) && sec.is_image(object) {
                if dropped(config, sec.name(object)) {
                    fates.push(Fate::EmptyGroup(sec.name(object), sec.characteristics));
                } else {
                    fates.push(Fate::Discarded(
                        sec.name(object),
                        sec.characteristics,
                        sec.alignment(),
                    ));
                }
            }
            continue;
        }
        if let Some(Selection::Associative(parent)) = sec.comdat
            && folded.contains(key.0, parent)
            && folded.leader_align(key.0, key.1).is_none()
        {
            // A folded section's unwind data goes with it (unless other
            // copies' unwind data was folded into it).
            continue;
        }
        if !folded.is_empty()
            && sec.name(object) == b".pdata"
            && pdata_function(r, f, s).is_some_and(|t| folded.contains(t.0, t.1))
        {
            // The .pdata of a function folded into another (a C++
            // funclet, .text$x, whose parent isn't folded): link.exe
            // keeps one entry per function.
            continue;
        }
        let align = sec
            .alignment()
            .max(folded.leader_align(key.0, key.1).unwrap_or(1));
        fates.push(Fate::Chunk {
            s: crate::n32(s),
            align,
            hash: turbonop_hash::name_hash(sec.name(object)),
            name: sec.name(object),
            characteristics: sec.characteristics,
            size: sec.size,
        });
    }
    fates
}

/// The files in order, but the code generated for `/GL` objects in two
/// parts, as link.exe lays it out: its functions in COMDATs (compiled with
/// `/Gy`, as `/O1` and `/O2` do) first, the rest where it joined the link
/// (after the files loaded before code generation, before those loaded
/// after).
fn visits(r: &Resolved) -> Vec<(usize, Part)> {
    let generated = r
        .files
        .iter()
        .position(|f| f.name == crate::resolve::LTCG_FILE);
    let join = (r.ltcg_join as usize).min(r.files.len());
    let mut visits: Vec<(usize, Part)> = Vec::with_capacity(r.files.len() + 1);
    for f in 0..r.files.len() {
        if generated.is_some_and(|g| g != f) && f == join {
            visits.push((generated.unwrap_or(0), Part::Rest));
        }
        visits.push((
            f,
            if generated == Some(f) {
                Part::Code
            } else {
                Part::All
            },
        ));
    }
    if generated.is_some() && join >= r.files.len() {
        visits.push((generated.unwrap_or(0), Part::Rest));
    }
    visits
}

/// The inputs' pieces, and where each is.
#[derive(Default)]
pub(super) struct Inputs {
    /// For each file's sections, its chunk (`u32::MAX`: not in the image).
    pub section_chunks: Vec<Vec<u32>>,
    /// The groups listed though nothing of theirs is in the image: each
    /// name and characteristics.
    pub empty_groups: Vec<(&'static [u8], u32)>,
    /// The DLLs imported from, as their first imports loaded.
    pub dlls: Vec<&'static [u8]>,
    /// For each import file with a thunk, the thunk's chunk.
    pub thunk_chunks: Map<u32, u32>,
    /// The delay-loaded DLLs' imports and code.
    pub delay_loaded: DelayLoaded,
}

impl Inputs {
    /// Puts the files' pieces in their groups, in the files' order.
    pub fn new(
        r: &Resolved,
        live: &Live,
        folded: &Folds,
        fates: &Fates,
        groups: &mut Groups<'_>,
    ) -> Inputs {
        let mut inputs = Inputs {
            section_chunks: Vec::with_capacity(r.files.len()),
            ..Inputs::default()
        };
        let mut dlls: turbonop_hash::Set<&[u8]> = turbonop_hash::Set::default();
        for (f, part) in visits(r) {
            match &r.files[f].kind {
                FileKind::Object { object, .. } => {
                    inputs.add_object(f, part, object, &fates.0[f], groups);
                }
                FileKind::Import { import, delay, .. } => {
                    inputs.section_chunks.push(Vec::new());
                    if *delay {
                        inputs.add_delay_loaded(r, live, f, import.dll, groups);
                    } else if live.imports[f] {
                        if dlls.insert(import.dll) {
                            inputs.dlls.push(import.dll);
                        }
                        inputs.add_thunk(r, live, f, groups);
                    }
                }
            }
        }
        // The folded sections: each one's chunk is its leader's.
        for ((f, s), (lf, ls)) in folded.iter() {
            let c = inputs.section_chunks[lf as usize][ls as usize];
            inputs.section_chunks[f as usize][s as usize] = c;
        }
        inputs
    }

    /// Adds the sections of `object` (file `f`) that `part` takes.
    fn add_object(
        &mut self,
        f: usize,
        part: Part,
        object: &Object,
        fates: &[Fate],
        groups: &mut Groups<'_>,
    ) {
        let mut mine = if part == Part::Rest {
            std::mem::take(&mut self.section_chunks[f])
        } else {
            vec![u32::MAX; object.sections.len()]
        };
        // (A COMDAT of code or its unwind data, and what goes with
        // code.)
        let code_section = |s: usize| {
            object.sections.get(s).is_some_and(|sec| {
                sec.comdat.is_some()
                    && (sec.characteristics & scn::CNT_CODE != 0
                        || sec.name(object) == b".xdata"
                        || sec.name(object) == b".pdata")
            })
        };
        let code = |s: u32| {
            code_section(s as usize)
                || matches!(
                    object.sections[s as usize].comdat,
                    Some(Selection::Associative(parent)) if code_section(parent as usize)
                )
        };
        for fate in fates {
            let s = match *fate {
                Fate::Chunk { s, .. } => Some(s),
                _ => None,
            };
            let take = match part {
                Part::All => true,
                Part::Code => s.is_none_or(code),
                Part::Rest => s.is_some_and(|s| !code(s)),
            };
            if !take {
                continue;
            }
            match *fate {
                // (Gathered from the fates at once: `Fates::discarded`.)
                Fate::Discarded(..) => {}
                Fate::EmptyGroup(name, characteristics) => {
                    self.empty_groups.push((name, characteristics));
                }
                Fate::Chunk {
                    s,
                    align,
                    hash,
                    name,
                    characteristics,
                    size,
                } => {
                    let chunk = Chunk {
                        uninitialized: characteristics & scn::CNT_UNINITIALIZED_DATA != 0,
                        ..Chunk::new(ChunkKind::Input(crate::n32(f), s), align, size)
                    };
                    mine[s as usize] = groups.add_hashed(hash, name, characteristics, chunk);
                }
            }
        }
        if part == Part::Rest {
            self.section_chunks[f] = mine;
        } else {
            self.section_chunks.push(mine);
        }
    }

    /// Adds import file `f`'s thunk, if something calls it: among the code
    /// (link.exe's `.text$mn` group).
    pub(super) fn add_thunk(
        &mut self,
        r: &Resolved,
        live: &Live,
        f: usize,
        groups: &mut Groups<'_>,
    ) {
        if live.thunks[f] {
            // x64's `jmp [rip+x]` (6 bytes, packed, as link.exe packs them;
            // x86's as long), ARM64's `adrp x16; ldr x16, [x16]; br x16`.
            let (align, size) = if r.config.target_machine().is_arm64() {
                (4, 12)
            } else {
                (1, 6)
            };
            let f = crate::n32(f);
            let c = groups.add(
                b".text$mn",
                CODE,
                Chunk::new(ChunkKind::Thunk(f), align, size),
            );
            self.thunk_chunks.insert(f, c);
        }
    }

    /// `(file, section)`'s chunk, or `u32::MAX`.
    pub fn chunk_of(&self, f: u32, s: u32) -> u32 {
        self.section_chunks
            .get(f as usize)
            .and_then(|c| c.get(s as usize))
            .copied()
            .unwrap_or(u32::MAX)
    }
}

/// Adds the commons that stay: each one's chunk.
pub(super) fn add_commons(r: &Resolved, live: &Live, groups: &mut Groups<'_>) -> Map<u32, u32> {
    let mut chunks = Map::default();
    for &g in &live.commons {
        if let Def::Common { size, .. } = r.globals[g as usize].def {
            let chunk = Chunk {
                uninitialized: true,
                ..Chunk::new(ChunkKind::Common(g), common_alignment(size), size)
            };
            chunks.insert(g, groups.add(b".bss", COMMON_DATA, chunk));
        }
    }
    chunks
}

/// The incremental layout's stubs: one for each global defined in code
/// that's kept, in the globals' order, and room for more (as after each
/// contribution). First in .text (`.text$il` before `.text$mn`), as
/// link.exe's incremental linking table. (Not with /GUARD yet: its tables
/// would list the stubs.)
pub(super) fn add_stubs(r: &Resolved, inputs: &Inputs, groups: &mut Groups<'_>) -> Map<u32, u32> {
    /// `jmp rel32`.
    const STUB: u32 = 5;
    let config = &r.config;
    let mut stubs: Map<u32, u32> = Map::default();
    if !config.incremental_layout() || config.guard_tables() {
        return stubs;
    }
    for (g, global) in r.globals.iter().enumerate() {
        if let Def::Section { file, section, .. } = global.def
            && inputs.chunk_of(file, section) != u32::MAX
            && let FileKind::Object { object, .. } = &r.files[file as usize].kind
            && object.sections[section as usize].characteristics & scn::MEM_EXECUTE != 0
        {
            let n = crate::n32(stubs.len());
            stubs.insert(crate::n32(g), n);
        }
    }
    if !stubs.is_empty() {
        let n = crate::n32(stubs.len());
        let slack = config.turbonop.slack.unwrap_or(super::room::DEFAULT_SLACK);
        let size = STUB * (n + n * slack / 100);
        groups.add(b".text$il", CODE, Chunk::new(ChunkKind::Stubs, 16, size));
    }
    stubs
}
