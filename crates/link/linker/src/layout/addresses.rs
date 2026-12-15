//! The sections' addresses and sizes, and their places in the file.

use super::chunk::{Chunk, ChunkKind};
use super::guard_targets::{GUARD_TARGET_ALIGN, uncrossed};
use super::room::tail_of;
use super::section_names::overflow_name;
use super::{Layout, OutputSection};
use crate::address::Rva;
use crate::index::ChunkId;
use crate::object::scn;
use turbonop_hash::Map;

/// A relink's pins: where the last link put what this one keeps in place
/// (see [`Layout::pin`]).
#[derive(Clone, Debug, Default)]
pub struct Pins {
    /// Each pinned chunk's RVA.
    pub at: Map<ChunkId, Rva>,
    /// The last link's sections (but `.reloc`), in order: name,
    /// characteristics, RVA, virtual size, file offset.
    pub sections: Vec<(Vec<u8>, u32, Rva, u32, u32)>,
}

/// The largest image: 2 GB.
pub const LARGEST_IMAGE: u32 = 1 << 31;

pub fn align_up(v: u32, a: u32) -> u32 {
    v.div_ceil(a.max(1)).saturating_mul(a.max(1))
}

/// Where a symbol is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// At this address (relative to the image base).
    Rva(Rva),
    /// An absolute value.
    Absolute(u64),
    /// Nowhere (an undefined symbol under `/FORCE:UNRESOLVED`, a section
    /// not in the image).
    None,
}

impl Layout {
    /// Section `i`'s virtual size as its header gives it: its own, but in
    /// the incremental layout as far as the next section, the room at its
    /// end too (the loader takes an image whose sections leave a gap in
    /// its addresses for none).
    pub fn header_virtual_size(&self, i: usize) -> u32 {
        let s = &self.sections[i];
        match self.sections.get(i + 1) {
            Some(next) if self.header_room > 0 => s.virtual_size.max(next.rva - s.rva),
            _ => s.virtual_size,
        }
    }
}

impl Layout {
    /// Sizes the headers for `header_sections` section headers: the Rich
    /// header (its padding depends on the room the headers have), the PE
    /// header after it.
    pub fn size_headers(&mut self, header_sections: usize) {
        let (entries, key, _) = &self.rich;
        let pe = if entries.is_empty() {
            self.stub_size
        } else {
            let padding = crate::rich::padding(
                *key,
                self.stub_size,
                entries.len(),
                header_sections,
                self.is_64,
                self.file_align,
            );
            crate::rich::pe_offset(self.stub_size, entries.len(), padding)
        };
        self.rich.2 = pe;
        let headers = pe
            + crate::n32(crate::image_headers::headers_size(
                self.is_64,
                header_sections + self.header_room as usize,
            ));
        self.headers_size = align_up(headers, self.file_align);
    }

    /// Pins a relink's layout to the last link's (`pins`): each output
    /// section where it was, each pinned chunk where it was; the sections
    /// the last link added for what overflowed, again; `.pdata` packed in
    /// its section again (it is sorted whole); and what isn't pinned (a
    /// contribution new, or grown past its room) moved to overflow sections
    /// appended after them, by kind. Lays the image out again. An error
    /// (and nothing changed) if a chunk that can't move isn't pinned.
    pub fn pin(&mut self, pins: Pins) -> Result<(), String> {
        // The last link's sections, in order, matched by name (base, then
        // overflow): each section's chunks that stay, and what moves.
        let in_section = |rva: Rva| {
            pins.sections
                .iter()
                .position(|s| rva >= s.2 && rva < s.2.saturating_add(s.3.max(1)))
        };
        let mut kept: Vec<Vec<ChunkId>> = vec![Vec::new(); pins.sections.len()];
        let mut moved: Vec<(ChunkId, u32)> = Vec::new();
        for s in &self.sections {
            let pdata = s.name == b".pdata";
            let Some(home) = pins.sections.iter().position(|p| p.0 == s.name) else {
                return Err(format!("{} is new", String::from_utf8_lossy(&s.name)));
            };
            for &c in &s.chunks {
                match pins.at.get(&c) {
                    _ if pdata => kept[home].push(c),
                    Some(&rva) => match in_section(rva) {
                        Some(i) => kept[i].push(c),
                        None => {
                            return Err(format!("chunk {} pinned outside every section", c.raw()));
                        }
                    },
                    None if self.slack.has(c) => moved.push((c, s.characteristics)),
                    None => {
                        return Err(format!(
                            "a chunk of {} can't move",
                            String::from_utf8_lossy(&s.name)
                        ));
                    }
                }
            }
        }
        // The sections: the last link's (base and overflow), then new
        // overflow sections, one per kind, in the order first needed.
        let old = std::mem::take(&mut self.sections);
        let mut sections: Vec<OutputSection> = pins
            .sections
            .iter()
            .zip(kept)
            .map(|((name, chars, ..), chunks)| {
                let base = old.iter().find(|s| &s.name == name);
                OutputSection {
                    name: name.clone(),
                    characteristics: base.map_or(*chars, |b| b.characteristics),
                    chunks,
                    rva: Rva::ZERO,
                    virtual_size: 0,
                    raw_size: 0,
                    file_offset: 0,
                    groups: base.map_or_else(Vec::new, |b| b.groups.clone()),
                }
            })
            .collect();
        // (Within a section, the chunks by address: the pinned ones'. Two
        // that overlap are a damaged state's.)
        for s in &mut sections {
            if s.name != b".pdata" {
                s.chunks
                    .sort_by_key(|c| pins.at.get(c).copied().unwrap_or(Rva::new(u32::MAX)));
                let mut end = 0u64;
                for c in &s.chunks {
                    let Some(&rva) = pins.at.get(c) else {
                        break;
                    };
                    if u64::from(rva.raw()) < end {
                        return Err(format!(
                            "chunks of {} pinned where others are",
                            String::from_utf8_lossy(&s.name)
                        ));
                    }
                    end = u64::from(rva.raw()) + u64::from(self.chunks[*c].size);
                }
            }
        }
        let first_new = sections.len();
        for (c, chars) in moved {
            let name = overflow_name(chars);
            match sections[first_new..].iter_mut().find(|s| s.name == name) {
                Some(s) => s.chunks.push(c),
                None => sections.push(OutputSection {
                    name: name.to_vec(),
                    characteristics: chars,
                    chunks: vec![c],
                    rva: Rva::ZERO,
                    virtual_size: 0,
                    raw_size: 0,
                    file_offset: 0,
                    groups: Vec::new(),
                }),
            }
        }
        self.sections = sections;
        self.pins = Some(pins);
        self.assign_addresses();
        Ok(())
    }

    /// [`Layout::assign_addresses`], pinned (see [`Layout::pin`]): the
    /// last link's sections where they were, their pinned chunks where they
    /// were, `.pdata` packed; the rest after them, as a full link places
    /// them. File offsets follow one another.
    fn assign_pinned(&mut self) {
        let Some(pins) = self.pins.take() else {
            return;
        };
        let mut rva = Rva::new(self.headers_size).align_up(self.section_align);
        let mut file = self.headers_size;
        for (i, s) in self.sections.iter_mut().enumerate() {
            let last = pins.sections.get(i).filter(|p| p.0 == s.name);
            s.rva = last.map_or(rva, |p| p.2);
            // (Where it was in the file, unless what precedes it now needs
            // more: then after it, as a full link places it. One that had
            // nothing in the file, none.)
            s.file_offset = last.filter(|p| p.4 != 0).map_or(file, |p| p.4.max(file));
            file = s.file_offset;
            let mut at = 0u32;
            // (A pinned section keeps its size, but `.pdata`, packed, whose
            // size its data directory gives: no zero entries.)
            let mut end = last.filter(|_| s.name != b".pdata").map_or(0, |p| p.3);
            let mut init_end = 0u32;
            for &c in &s.chunks {
                let chunk = &mut self.chunks[c];
                let room = self.slack.of(c);
                match pins.at.get(&c) {
                    Some(&pinned) if s.name != b".pdata" => chunk.rva = pinned,
                    _ => {
                        at = align_up(at, chunk.align);
                        if let Some(places) = self.page_crossers.get(&c) {
                            at = uncrossed(s.rva, at, chunk.align, places);
                        }
                        chunk.rva = s.rva.saturating_add(at);
                        at = at.saturating_add(chunk.size).saturating_add(room);
                    }
                }
                let to = (chunk.rva - s.rva)
                    .saturating_add(chunk.size)
                    .saturating_add(room);
                end = end.max(to);
                if !chunk.uninitialized {
                    init_end = init_end.max(to);
                }
            }
            s.virtual_size = end.max(at);
            // (The room at its end again, as the full link's: as far as the
            // next section, where it's pinned, allows.)
            let room = tail_of(true, self.tail_room, &s.name, s.virtual_size);
            let in_file = if init_end >= s.virtual_size && init_end > 0 {
                room
            } else {
                0
            };
            let mut raw = align_up(init_end.saturating_add(in_file), self.section_align);
            if let Some(next) = pins
                .sections
                .get(i + 1)
                .filter(|p| p.4 != 0 && s.file_offset != 0)
            {
                raw = raw
                    .min(next.4.saturating_sub(s.file_offset))
                    .max(align_up(init_end, self.section_align));
            }
            s.raw_size = raw;
            if s.raw_size == 0 {
                s.file_offset = 0;
            }
            file = file.saturating_add(s.raw_size);
            rva = (s.rva)
                .saturating_add(s.virtual_size.saturating_add(room).max(1))
                .align_up(self.section_align);
        }
        self.image_size = rva.raw();
        self.file_size = file;
        self.pins = Some(pins);
    }

    /// What sections' addresses are multiples of: the larger of their two
    /// alignments, so `/FILEALIGN:8192` puts them 8192 bytes apart in
    /// memory too.
    fn address_align(&self) -> u32 {
        self.section_align.max(self.file_align)
    }

    /// Whether the image is larger than one can be (link.exe's limit, on
    /// every machine).
    pub fn is_too_large(&self) -> bool {
        self.image_size > LARGEST_IMAGE
    }

    /// Gives every section and chunk its address and file offset. (What
    /// has no room in 32 bits is at the last address there is: the image is
    /// then too large.)
    pub fn assign_addresses(&mut self) {
        if self.pins.is_some() {
            self.assign_pinned();
            return;
        }
        let rva = Rva::new(self.headers_size).align_up(self.address_align());
        self.assign_from(0, rva, self.headers_size);
    }

    /// [`Layout::assign_addresses`] of the sections from the `first`th, the
    /// first of them at `rva`, and at `file` in the file.
    fn assign_from(&mut self, first: usize, mut rva: Rva, mut file: u32) {
        let address_align = self.address_align();
        let (incremental, percent) = (self.header_room > 0, self.tail_room);
        for s in &mut self.sections[first..] {
            // (The last given counts.)
            let mut own = self.aligned_sections.iter().rev();
            if let Some((_, align)) = own.find(|(name, _)| *name == s.name) {
                rva = rva.align_up(*align);
            }
            s.rva = rva;
            s.file_offset = file;
            let mut at = 0u32;
            let mut init_end = 0u32;
            // Each group starts at the largest alignment of its chunks (as
            // link.exe places them: utility.obj's 8-byte .bss starts .bss on
            // 16 bytes when another .bss in the group wants 16).
            let mut group_start: Map<ChunkId, u32> = Map::default();
            // (The thread-local template, .tls and .tls$*, starts at its
            // largest alignment, as link.exe places it: /Z7 clang's 8-byte
            // .tls (_tls_start) on 16 bytes when merged into .rdata after an
            // 8-byte .rtc$TZZ; its other groups as any, .tls$ZZZ on 8.)
            let template = |name: &[u8]| name == b".tls" || name.starts_with(b".tls$");
            let largest = |chunks: &[ChunkId]| {
                chunks
                    .iter()
                    .map(|&c| self.chunks[c].align)
                    .max()
                    .unwrap_or(1)
            };
            let tls_align = s
                .groups
                .iter()
                .filter(|(name, _)| template(name))
                .map(|(_, chunks)| largest(chunks))
                .max()
                .unwrap_or(1);
            let mut template_started = false;
            for (name, chunks) in &s.groups {
                if let Some(&first) = chunks.first() {
                    let mut align = largest(chunks);
                    if template(name) && !template_started {
                        template_started = true;
                        align = align.max(tls_align);
                    }
                    group_start.insert(first, align);
                }
            }
            // With /FUNCTIONPADMIN, padding before each piece of code (a
            // function, a funclet, an import thunk), then its alignment.
            for &c in &s.chunks {
                let group_align = group_start.get(&c).copied().unwrap_or(1);
                let pad = if self.padded.contains(&c) {
                    self.function_pad
                } else {
                    0
                }
                .max(self.export_pads.get(&c).copied().unwrap_or(0));
                let chunk = &mut self.chunks[c];
                let mut align = chunk.align.max(group_align);
                if pad > 0 {
                    // (A group starts as aligned as its chunks, the padding
                    // counted from before that; the chunk after both,
                    // aligned only as it asks.)
                    let start = align_up(at, group_align);
                    if group_start.contains_key(&c) {
                        self.group_starts.insert(c, rva.saturating_add(start));
                    }
                    at = start.max(at.saturating_add(pad));
                    align = chunk.align;
                }
                at = align_up(at, align);
                if let Some(&past) = self.target_offsets.get(&c) {
                    // (A group starts before that.)
                    if group_start.contains_key(&c) {
                        self.group_starts.entry(c).or_insert(rva.saturating_add(at));
                    }
                    at = align_up(at.saturating_add(past), GUARD_TARGET_ALIGN).saturating_sub(past);
                }
                if let Some(places) = self.page_crossers.get(&c) {
                    at = uncrossed(rva, at, align, places);
                }
                chunk.rva = rva.saturating_add(at);
                at = at.saturating_add(chunk.size);
                // (The incremental layout's room after it; ARM64's room for
                // thunks.)
                at = at.saturating_add(self.slack.of(c));
                if let Some(&room) = self.islands.get(&c) {
                    at = at.saturating_add(room);
                }
                if !chunk.uninitialized {
                    init_end = at;
                }
            }
            // (Uninitialized data takes none of the file, but where sections
            // aren't mapped one by one: there, in a section that has any
            // other contents, or had.)
            if self.mapped_whole && s.characteristics & scn::CNT_UNINITIALIZED_DATA == 0 {
                init_end = at;
            }
            s.virtual_size = at;
            // (In the incremental layout, to the page: a relink's section can
            // grow in its page without moving the next in the file. And the
            // room at its end: in the file for a section all of whose bytes
            // are, else only in its addresses, for uninitialized data.)
            let raw_align = if self.header_room > 0 {
                self.section_align
            } else {
                self.file_align
            };
            let room = tail_of(incremental, percent, &s.name, at);
            let in_file = if init_end == at && init_end > 0 {
                room
            } else {
                0
            };
            s.raw_size = align_up(init_end.saturating_add(in_file), raw_align);
            if s.raw_size == 0 {
                s.file_offset = 0;
            }
            file = file.saturating_add(s.raw_size);
            rva = rva
                .saturating_add(at.saturating_add(room).max(1))
                .align_up(address_align);
        }
        self.image_size = rva.raw();
        self.file_size = file;
    }

    /// Whether `section` has base relocations (type 0, padding, too: a
    /// block is of a page of one section).
    pub fn has_base_relocations(&self, section: &OutputSection) -> bool {
        let pages = section.rva..section.rva + section.virtual_size;
        let mut rest = &self.base_relocations[..];
        while let Some((&[a, b, c, d, e, f, g, h], _)) = rest.split_first_chunk() {
            if pages.contains(&Rva::new(u32::from_le_bytes([a, b, c, d]))) {
                return true;
            }
            let size = u32::from_le_bytes([e, f, g, h]).max(8) as usize;
            rest = rest.get(size..).unwrap_or_default();
        }
        false
    }

    /// Adds the `.reloc` section (after every other section).
    pub fn add_base_relocations(&mut self, data: Vec<u8>) {
        if data.is_empty() {
            // No .reloc: the headers have no room kept for it (as link.exe
            // sizes them: a hello world without relocations has 0x200).
            let headers_size = self.headers_size;
            self.size_headers(self.sections.len());
            if self.headers_size != headers_size {
                self.assign_addresses();
            }
            return;
        }
        let c = self.chunks.push(Chunk {
            kind: ChunkKind::BaseRelocations,
            align: 4,
            size: u32::try_from(data.len()).unwrap_or(u32::MAX),
            uninitialized: false,
            rva: Rva::ZERO,
        });
        self.sections.push(OutputSection {
            name: b".reloc".to_vec(),
            characteristics: scn::CNT_INITIALIZED_DATA | scn::MEM_DISCARDABLE | scn::MEM_READ,
            chunks: vec![c],
            rva: Rva::ZERO,
            virtual_size: 0,
            raw_size: 0,
            file_offset: 0,
            groups: Vec::new(),
        });
        self.base_relocations = data;
        if self.pins.is_some() {
            self.assign_pinned();
        } else {
            // (What precedes it is where it was.)
            let last = self.sections.len() - 1;
            self.assign_from(last, Rva::new(self.image_size), self.file_size);
        }
    }

    /// Where a COFF group of `chunks` starts: at its first chunk, the padding
    /// before that included. `None` if it has none.
    pub(crate) fn group_start(&self, chunks: &[ChunkId]) -> Option<Rva> {
        let first = chunks.first().and_then(|c| self.group_starts.get(c));
        let lowest = || chunks.iter().map(|&c| self.chunks[c].rva).min();
        first.copied().or_else(lowest)
    }

    /// The file offset of `rva` (in a section's initialized data).
    pub fn file_offset_of(&self, rva: Rva) -> Option<u32> {
        let s = self
            .sections
            .iter()
            .find(|s| rva >= s.rva && rva < s.rva + s.raw_size)?;
        Some(s.file_offset + (rva - s.rva))
    }
}
