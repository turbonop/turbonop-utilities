//! Writing the image: its headers, then every chunk at once (each into
//! its own part of the output, split with `split_at_mut`, relocated in
//! place), the base relocations, and `.pdata` sorted.

mod base_relocations;
mod branches;
mod chunks;
mod coff_groups;
mod fixups;
mod function_table;
mod headers;
mod import_tables;
mod input;
mod linker_data;
mod map;
mod patches;
mod places;
mod relocator;
mod thunks;

use crate::address::Rva;
use crate::config::{Config, Machine};
use crate::diagnostic::Diagnostic;
use crate::image_headers::ImageHeaders;
use crate::index::{ChunkId, DllId, GlobalId, List, Place};
use crate::layout::{Chunk, ChunkKind, Layout};
use crate::object::scn;
use crate::resolve::{Def, FileKind, Resolved};
pub use base_relocations::base_relocation_blocks;
pub use coff_groups::vc_feature_counts;
use function_table::sort_function_table;
pub use patches::{Patch, PatchList};
use relocator::Problem;
pub use relocator::Relocator;
use std::mem::{offset_of, size_of};
use std::ops::Range;
use turbonop_coff::relocation::Types;
use turbonop_pe_image::exports::ExportDirectory;
use turbonop_pe_image::load_config::field;
use turbonop_pe_image::raw::DebugDirectory;
use turbonop_pe_image::tls;

/// The global named `name` (as the image's machine decorates it), if it is
/// defined: /FORCE:UNRESOLVED gives an undefined one an address, 0, and
/// link.exe no directory.
fn defined(r: &Resolved, name: &[u8]) -> Option<GlobalId> {
    r.names
        .get(&r.config.symbol(name)[..])
        .filter(|&g| r.globals[g].def != Def::Undefined)
}

/// What the writer needs to find targets.
pub struct Image<'a> {
    r: &'a Resolved,
    l: &'a Layout,
    base: u64,
    /// Each DLL's import address table chunk.
    iat: List<DllId, Option<ChunkId>>,
    /// The TLS template's range (the .tls groups' chunks), if any.
    tls: Option<(Rva, Rva)>,
    /// The delay-load chunks' addresses, by kind.
    delay: turbonop_hash::Map<ChunkKind, Rva>,
    /// The linker's own chunks (not inputs', commons', thunks'), the
    /// first of each kind, by kind: not each found among millions.
    own: turbonop_hash::Map<ChunkKind, ChunkId>,
    /// The incremental layout's stubs' address, if it has them.
    stubs: Option<Rva>,
    relocator: Relocator,
    /// The link's time stamp: taken once, for every place that holds it.
    stamp: u32,
}

impl<'a> Image<'a> {
    /// The image to write.
    pub fn new(r: &'a Resolved, l: &'a Layout) -> Image<'a> {
        // (The linker's own chunks are a few among millions: looked for on
        // every core. The thread-local template's from its groups, not by
        // every input section's name.)
        const STRETCH: usize = 1 << 16;
        let chunks = l.chunks.as_slice();
        let few = turbonop_par::map_range(chunks.len().div_ceil(STRETCH), 1, |n| {
            let start = n * STRETCH;
            let stretch = &chunks[start..chunks.len().min(start + STRETCH)];
            let stretch = stretch.iter().enumerate();
            stretch
                .filter(|(_, c)| !c.kind.is_one_of_many())
                .map(|(i, _)| ChunkId::new(start + i))
                .collect::<Vec<_>>()
        });
        let mut iat = l.dlls.filled(None);
        let mut delay = turbonop_hash::Map::default();
        let mut own: turbonop_hash::Map<ChunkKind, ChunkId> = turbonop_hash::Map::default();
        let delays = !l.delay_dlls.is_empty();
        for i in few.into_iter().flatten() {
            let Chunk { kind, rva, .. } = l.chunks[i];
            own.entry(kind).or_insert(i);
            if let ChunkKind::ImportAddresses(d) = kind {
                iat[d] = Some(i);
            }
            if delays {
                delay.insert(kind, rva);
            }
        }
        let mut tls: Option<(Rva, Rva)> = None;
        // (Only an image with a TLS directory has a template: without one,
        // link.exe's SECREL to a .tls variable is from its section's start
        // as any.)
        let templated = defined(r, b"_tls_used").is_some();
        let mut add_tls = |c: &crate::layout::Chunk| {
            if templated
                && let ChunkKind::Input(f, s) = c.kind
                && let FileKind::Object { object, .. } = &r.files[f].kind
                && object.sections[s].name(object).starts_with(b".tls")
            {
                let (lo, hi) = tls.unwrap_or((Rva::new(u32::MAX), Rva::ZERO));
                tls = Some((lo.min(c.rva), hi.max(c.rva + c.size.max(1))));
            }
        };
        if l.sections.iter().all(|s| s.groups.is_empty()) {
            l.chunks.iter().for_each(&mut add_tls);
        } else {
            for (_, chunks) in l
                .sections
                .iter()
                .flat_map(|s| &s.groups)
                .filter(|(name, _)| name.starts_with(b".tls"))
            {
                for &c in chunks {
                    add_tls(&l.chunks[c]);
                }
            }
        }
        let stubs = own.get(&ChunkKind::Stubs).map(|&c| l.chunks[c].rva);
        let relocator = Relocator {
            base: r.config.image_base(),
            sections: l.sections.iter().map(|s| (s.rva, s.virtual_size)).collect(),
            tls,
            types: r.config.target_machine().relocation_types(),
            fixed: r.config.fixed(),
            large_addresses: r.config.target_machine().is_64() && r.config.large_addresses(),
        };
        Image {
            r,
            l,
            base: r.config.image_base(),
            iat,
            tls,
            delay,
            own,
            stubs,
            relocator,
            stamp: timestamp(&r.config),
        }
    }

    /// The link's time stamp (the headers', the debug directory's, the
    /// PDB's signature).
    pub fn time_stamp(&self) -> u32 {
        self.stamp
    }

    /// The relocations' arithmetic (see [`Relocator`]), and the stubs'
    /// address.
    pub fn relocator(&self) -> (&Relocator, Option<Rva>) {
        (&self.relocator, self.stubs)
    }

    /// Whether the image's code is ARM64's.
    fn arm64(&self) -> bool {
        self.relocator.types == Types::Arm64
    }

    /// Whether the image's code is x86's.
    fn x86(&self) -> bool {
        self.relocator.types == Types::I386
    }

    /// The globals that are another's names: that one's, and their own.
    pub(crate) fn aliases(&self) -> Vec<(&'static [u8], &'static [u8])> {
        self.r
            .globals
            .iter()
            .filter_map(|g| match g.def {
                Def::Alias(t) => {
                    let target = self.r.definition(t);
                    Some((self.r.globals[target].name, g.name))
                }
                _ => None,
            })
            .collect()
    }

    /// Whether `chunk`, in a code section, is code: an object's, by its
    /// section, or the linker's (thunks and stubs), not data merged there.
    fn is_code(&self, chunk: &Chunk) -> bool {
        match chunk.kind {
            ChunkKind::Input(f, s) => match &self.r.files[f].kind {
                FileKind::Object { object, .. } => {
                    object.sections[s].characteristics & scn::CNT_CODE != 0
                }
                FileKind::Import { .. } => false,
            },
            ChunkKind::Thunk(_)
            | ChunkKind::Stubs
            | ChunkKind::TailMerge(_)
            | ChunkKind::DelayThunk(_) => true,
            _ => false,
        }
    }

    /// Writes the whole image.
    pub fn write(&self, entry: Option<GlobalId>) -> (Vec<u8>, Vec<Diagnostic>) {
        let mut out = vec![0u8; self.l.file_size as usize];
        self.headers(&mut out, entry);

        // Each chunk's bytes, split off in file order.
        let mut parts: Vec<(ChunkId, &mut [u8])> = Vec::new();
        let mut rest: &mut [u8] = &mut out[self.l.headers_size as usize..];
        let mut at = self.l.headers_size;
        for sec in &self.l.sections {
            if sec.raw_size == 0 {
                continue;
            }
            // (A gap before it, in a relink's file: what was there before.)
            let gap = sec.file_offset.saturating_sub(at) as usize;
            rest = std::mem::take(&mut rest).split_at_mut(gap).1;
            at += crate::n32(gap);
            debug_assert_eq!(sec.file_offset, at);
            let (mine, tail) = rest.split_at_mut(sec.raw_size as usize);
            rest = tail;
            at += sec.raw_size;
            let mut mine = mine;
            let mut offset = 0u32;
            // Padding after code in a code section, up to the next chunk
            // with contents, is int3 (0xCC), as link.exe's: part of the
            // code's piece here. After data merged there, after the last
            // such chunk (before an empty group's place at the end), and in
            // ARM64's, zeros. (Up to an empty section an object has, int3
            // too: x86 LIBCMT's llshl.obj's, after a DLL's code.)
            let padded = sec.characteristics & scn::CNT_CODE != 0 && !self.arm64();
            // (The last chunk with contents, its piece split off once what
            // follows it is known: `offset` is where it starts until then.)
            let mut last: Option<(ChunkId, usize)> = None;
            for &c in &sec.chunks {
                let chunk = &self.l.chunks[c];
                if chunk.size == 0 && !matches!(chunk.kind, ChunkKind::Input(..)) {
                    continue;
                }
                let start = chunk.rva - sec.rva;
                if let Some((last, size)) = last.take() {
                    let size = if padded && !chunk.uninitialized {
                        (start - offset) as usize
                    } else {
                        size
                    };
                    let (part, tail) = std::mem::take(&mut mine).split_at_mut(size);
                    parts.push((last, part));
                    mine = tail;
                    offset += crate::n32(size);
                }
                if chunk.uninitialized {
                    // (Uninitialized data among initialized: zeros in the
                    // file, and the padding before it.)
                    let end = (start + chunk.size - offset) as usize;
                    if end > mine.len() {
                        continue;
                    }
                    let (_, tail) = std::mem::take(&mut mine).split_at_mut(end);
                    mine = tail;
                    offset = start + chunk.size;
                    continue;
                }
                let (gap, tail) = std::mem::take(&mut mine).split_at_mut((start - offset) as usize);
                // (Before the first: `/FUNCTIONPADMIN`'s.)
                if padded && offset == 0 {
                    gap.fill(0xCC);
                }
                mine = tail;
                offset = start;
                last = Some((c, chunk.size as usize));
            }
            if let Some((last, size)) = last {
                parts.push((last, mine.split_at_mut(size).0));
            }
        }
        let problems = std::sync::Mutex::new(Vec::new());
        turbonop_par::for_each_chunk_mut(&mut parts, 64, |part| {
            let mut mine = Vec::new();
            for (c, bytes) in part.iter_mut() {
                let chunk = &self.l.chunks[*c];
                let (bytes, padding) = bytes.split_at_mut(chunk.size as usize);
                if !padding.is_empty() && self.is_code(chunk) {
                    padding.fill(0xCC);
                }
                mine.extend(self.chunk(*c, bytes));
            }
            if !mine.is_empty() {
                problems
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .extend(mine);
            }
        });
        let mut problems = problems
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // (The objects' the last object first, as link.exe says them, each
        // one's in its sections' order; stable: a section's are in order.)
        problems.sort_by(|a, b| {
            let message = |p: &Problem| p.place.is_none().then(|| p.error.message.clone());
            (a.place, message(a)).cmp(&(b.place, message(b)))
        });
        let problems = problems.into_iter().map(|p| p.error).collect();
        drop(parts);
        // ARM64's range-extension thunks, in their rooms.
        for (at, words) in self.range_thunk_words() {
            let o = self.file_offset(at) as usize;
            for (k, w) in words.iter().enumerate() {
                out[o + 4 * k..o + 4 * k + 4].copy_from_slice(&w.to_le_bytes());
            }
        }

        // `.pdata`, sorted by function (the loader searches it).
        if let Some((i, rva, size)) = self.l.function_table() {
            let p = &self.l.sections[i];
            let start = (p.file_offset + (rva - p.rva)) as usize;
            let entry = self.function_entry() as usize;
            sort_function_table(&mut out[start..start + size as usize], entry);
        }
        // The TLS directory's Characteristics: the TLS data's alignment (its
        // .tls groups' largest), as link.exe fills it in.
        if let Some(g) = defined(self.r, b"_tls_used")
            && let Some(rva) = self.rva_of(g)
        {
            let align = self
                .l
                .chunks
                .iter()
                .filter(|c| self.tls.is_some_and(|(lo, hi)| c.rva >= lo && c.rva < hi))
                .map(|c| c.align)
                .max()
                .unwrap_or(1);
            let is64 = self.r.config.machine.is_none_or(Machine::is_64);
            // (Its last field.)
            let field = (self.file_offset(rva) + tls::directory_size(is64) - 4) as usize;
            let bits = scn::aligned(align);
            if let Some(f) = out.get_mut(field..field + 4) {
                let old = u32::from_le_bytes([f[0], f[1], f[2], f[3]]);
                f.copy_from_slice(&((old & !scn::ALIGN_MASK) | bits).to_le_bytes());
            }
        }
        // `/DEPENDENTLOADFLAG`: the load configuration's
        // DependentLoadFlags, whatever its Size (its data has them:
        // `load_config`).
        if let Some(flags) = self.r.config.dependent_load_flag
            && let Some(g) = defined(self.r, b"_load_config_used")
            && let Some(rva) = self.rva_of(g)
        {
            let is64 = self.r.config.machine.is_none_or(Machine::is_64);
            let (at_32, at_64, _) = field::DEPENDENT_LOAD_FLAGS;
            let offset = usize::from(if is64 { at_64 } else { at_32 });
            let start = self.file_offset(rva) as usize;
            if let Some(f) = out.get_mut(start + offset..start + offset + 2) {
                f.copy_from_slice(&flags.to_le_bytes());
            }
        }
        // /Brepro, as link.exe's IMAGE::Normalize does it: the SHA-256 of
        // the image with its time stamps (the file header's, each debug
        // directory entry's, the export directory's) and the PDB's GUID and
        // age set to all ones, and the repro entry's length and hash to
        // zeros; then the hash in the repro entry, its last 4 bytes as every
        // time stamp, its first 16 as the PDB's GUID (the age as it was).
        if let Some(c) = self.own_chunk(ChunkKind::Repro) {
            use sha2::Digest;
            let repro = self.file_offset(c.rva) as usize;
            let mut stamps: Vec<usize> = ImageHeaders::of(&out)
                .map(|headers| headers.time_stamp())
                .into_iter()
                .collect();
            if let Some(d) = self.own_chunk(ChunkKind::DebugDirectory) {
                let at = self.file_offset(d.rva) as usize;
                for i in 0..crate::layout::debug_entries(&self.r.config).len() {
                    stamps.push(
                        at + i * size_of::<DebugDirectory>()
                            + offset_of!(DebugDirectory, time_date_stamp),
                    );
                }
            }
            if let Some(e) = self.own_chunk(ChunkKind::Exports) {
                let at = self.file_offset(e.rva) as usize;
                stamps.push(at + offset_of!(ExportDirectory, time_date_stamp));
            }
            let guid = self
                .own_chunk(ChunkKind::CodeView)
                .map(|cv| self.file_offset(cv.rva) as usize + 4);
            // (In the image itself, hundreds of megabytes: what the hash
            // isn't written over is kept, and put back.)
            let mut blank = |range: Range<usize>, with: u8| -> Vec<u8> {
                let was = out[range.clone()].to_vec();
                out[range].fill(with);
                was
            };
            for &at in &stamps {
                blank(at..at + 4, 0xFF);
            }
            let age = guid.map(|at| {
                blank(at..at + 16, 0xFF);
                (at + 16, blank(at + 16..at + 20, 0xFF))
            });
            let length = (repro, blank(repro..repro + 4, 0));
            blank(repro + 4..repro + 36, 0);
            let hash: [u8; 32] = sha2::Sha256::digest(&out).into();
            for (at, was) in age.into_iter().chain([length]) {
                out[at..at + 4].copy_from_slice(&was);
            }
            out[repro + 4..repro + 36].copy_from_slice(&hash);
            for &at in &stamps {
                out[at..at + 4].copy_from_slice(&hash[28..]);
            }
            if let Some(at) = guid {
                out[at..at + 16].copy_from_slice(&hash[..16]);
            }
        }
        (out, problems)
    }
}

/// The image's time stamp: now, or 0 for `/Brepro`.
pub fn timestamp(c: &Config) -> u32 {
    if c.repro {
        return 0;
    }
    time_now()
}

/// The time now, as an image's time stamp has it.
pub fn time_now() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX))
}
