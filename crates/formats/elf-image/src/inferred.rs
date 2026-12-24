//! The sections of an image whose section headers are gone (`llvm-strip
//! --strip-sections`, a packer, a loader's copy): what its program headers
//! and dynamic section locate, which the loader itself goes by.

use alloc::vec::Vec;

use turbonop_core::bytes_at;
use turbonop_elf::{
    Class, DynamicTag, FileType, MAX_ENTRIES, Machine, Section, SectionType, SegmentType, eh_frame,
    section_flags, segment_flags,
};

use crate::file::{Dynamic, ImageFile, Segment};
use crate::read_u32;

/// What a section found is, but for its place in the table.
#[derive(Clone, Copy, Debug)]
struct Found {
    name: &'static [u8],
    kind: SectionType,
    addr: u64,
    /// Its size, if something says; else it runs to the next one.
    size: Option<u64>,
    entsize: u64,
    link: Link,
}

/// The section another's `sh_link` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Link {
    None,
    Symbols,
    Strings,
}

/// The names of what of the segments no table is in.
const CODE: &[u8] = b"[code]";
const READ_ONLY: &[u8] = b"[read-only data]";
const WRITABLE: &[u8] = b"[data]";
const ZERO_FILL: &[u8] = b"[zero-fill data]";

impl ImageFile<'_> {
    /// Whether its sections are those its segments and dynamic section show
    /// ([`ImageFile::with_sections_inferred`]), not section headers'.
    pub fn sections_inferred(&self) -> bool {
        self.inferred
    }

    /// This image, with sections if it has no section headers (none but the
    /// null one): the tables its program headers and dynamic section
    /// locate, by the names linkers give them, and what is left of each
    /// loaded segment, by what it holds (`[code]`, `[data]`, ...). What
    /// they don't say (which bytes are `.plt`'s, or `.got`'s) isn't told
    /// apart from the rest. Core files, whose segments are memory, are left
    /// as they are.
    #[must_use]
    pub fn with_sections_inferred(mut self) -> Self {
        let linked = matches!(
            self.header().kind,
            FileType::Executable | FileType::SharedObject
        );
        let described = self.sections().iter().any(|s| s.kind != SectionType::NULL);
        if !linked || described {
            return self;
        }
        let tables = self.tables();
        let sections = self.lay_out(tables);
        if sections.len() > 1 {
            self.elf = self.elf.with_sections(sections);
            self.inferred = true;
        }
        self
    }

    /// The tables the program headers and the dynamic section locate.
    fn tables(&self) -> Vec<Found> {
        let word = self.class().word_size();
        let mut out = Vec::new();
        let mut add = |name, kind, addr, size, entsize, link| {
            out.push(Found {
                name,
                kind,
                addr,
                size,
                entsize,
                link,
            });
        };
        let dynamic = self.dynamic();
        let value = |tag: DynamicTag| dynamic.iter().find(|d| d.tag == tag).map(|d| d.value);
        if let Some(symbols) = value(DynamicTag::SYMTAB) {
            let entry = match self.class() {
                Class::Elf32 => 16,
                Class::Elf64 => 24,
            };
            let count = self.dynamic_symbol_count(&dynamic);
            let size = count.map(|n| n.saturating_mul(entry));
            let kind = SectionType::DYNSYM;
            add(b".dynsym", kind, symbols, size, entry, Link::Strings);
            if let Some(versions) = value(DynamicTag::VERSYM) {
                let size = count.map(|n| n.saturating_mul(2));
                let kind = SectionType::GNU_VERSYM;
                add(b".gnu.version", kind, versions, size, 2, Link::Symbols);
            }
        }
        if let Some(strings) = value(DynamicTag::STRTAB) {
            let size = value(DynamicTag::STRSZ);
            let kind = SectionType::STRTAB;
            add(b".dynstr", kind, strings, size, 0, Link::None);
        }
        // (Those with no size: to the next, as a linker lays them out.)
        for (tag, name, kind, link) in [
            (
                DynamicTag::HASH,
                &b".hash"[..],
                SectionType::HASH,
                Link::Symbols,
            ),
            (
                DynamicTag::GNU_HASH,
                b".gnu.hash",
                SectionType::GNU_HASH,
                Link::Symbols,
            ),
            (
                DynamicTag::VERNEED,
                b".gnu.version_r",
                SectionType::GNU_VERNEED,
                Link::Strings,
            ),
            (
                DynamicTag::VERDEF,
                b".gnu.version_d",
                SectionType::GNU_VERDEF,
                Link::Strings,
            ),
        ] {
            if let Some(addr) = value(tag) {
                add(name, kind, addr, None, 0, link);
            }
        }
        let with_addends = value(DynamicTag::PLTREL) == Some(DynamicTag::RELA.0);
        let (plt, plt_kind, plt_entry) = if with_addends {
            (&b".rela.plt"[..], SectionType::RELA, 3 * word)
        } else {
            (&b".rel.plt"[..], SectionType::REL, 2 * word)
        };
        for (tag, size, name, kind, entsize, link) in [
            (
                DynamicTag::RELA,
                DynamicTag::RELASZ,
                &b".rela.dyn"[..],
                SectionType::RELA,
                3 * word,
                Link::Symbols,
            ),
            (
                DynamicTag::REL,
                DynamicTag::RELSZ,
                b".rel.dyn",
                SectionType::REL,
                2 * word,
                Link::Symbols,
            ),
            (
                DynamicTag::JMPREL,
                DynamicTag::PLTRELSZ,
                plt,
                plt_kind,
                plt_entry,
                Link::Symbols,
            ),
            (
                DynamicTag::RELR,
                DynamicTag::RELRSZ,
                b".relr.dyn",
                SectionType::RELR,
                word,
                Link::None,
            ),
            (
                DynamicTag::PREINIT_ARRAY,
                DynamicTag::PREINIT_ARRAYSZ,
                b".preinit_array",
                SectionType::PREINIT_ARRAY,
                word,
                Link::None,
            ),
            (
                DynamicTag::INIT_ARRAY,
                DynamicTag::INIT_ARRAYSZ,
                b".init_array",
                SectionType::INIT_ARRAY,
                word,
                Link::None,
            ),
            (
                DynamicTag::FINI_ARRAY,
                DynamicTag::FINI_ARRAYSZ,
                b".fini_array",
                SectionType::FINI_ARRAY,
                word,
                Link::None,
            ),
        ] {
            if let (Some(addr), Some(size)) = (value(tag), value(size)) {
                add(name, kind, addr, Some(size), entsize, link);
            }
        }
        for p in self.segments().iter().filter(|p| p.filesz > 0) {
            let (name, kind, entsize, link): (&'static [u8], _, _, _) = match p.kind {
                SegmentType::DYNAMIC => {
                    (b".dynamic", SectionType::DYNAMIC, 2 * word, Link::Strings)
                }
                SegmentType::INTERP => (b".interp", SectionType::PROGBITS, 0, Link::None),
                SegmentType::NOTE => (b".note", SectionType::NOTE, 0, Link::None),
                SegmentType::GNU_EH_FRAME => {
                    if let Some((addr, size)) = self.frames_of(p) {
                        let kind = SectionType::PROGBITS;
                        add(b".eh_frame", kind, addr, Some(size), 0, Link::None);
                    }
                    (b".eh_frame_hdr", SectionType::PROGBITS, 0, Link::None)
                }
                // (A processor's own types' values are each machine's.)
                kind if kind.0 == SectionType::ARM_EXIDX.0 && self.machine() == Machine::ARM => {
                    (b".ARM.exidx", SectionType::ARM_EXIDX, 8, Link::None)
                }
                _ => continue,
            };
            add(name, kind, p.vaddr, Some(p.filesz), entsize, link);
        }
        out
    }

    /// How many symbols the dynamic symbol table has, as its hash tables
    /// say.
    fn dynamic_symbol_count(&self, dynamic: &[Dynamic]) -> Option<u64> {
        let table = |tag: DynamicTag| {
            let addr = dynamic.iter().find(|d| d.tag == tag)?.value;
            self.address_to_offset(addr)
        };
        let word = |at: u64, i: u64| {
            let at = at.checked_add(i.checked_mul(4)?)?;
            read_u32(self.data(), at, self.endian())
        };
        // `.hash`: its buckets' count, and its chain's: one for each symbol.
        if let Some(count) = table(DynamicTag::HASH).and_then(|at| word(at, 1)) {
            return Some(u64::from(count));
        }
        // `.gnu.hash`: the last symbol of the last bucket's chain, whose
        // hash has its low bit set.
        let at = table(DynamicTag::GNU_HASH)?;
        let [buckets, first, bloom] = [word(at, 0)?, word(at, 1)?, word(at, 2)?].map(u64::from);
        let start = 4 + bloom.checked_mul(self.class().word_size() / 4)?;
        let last = (0..buckets.min(MAX_ENTRIES))
            .map_while(|i| word(at, start + i))
            .max()
            .map_or(0, u64::from);
        if last < first {
            return Some(first);
        }
        let chain = start + buckets;
        (last..last.saturating_add(MAX_ENTRIES))
            .map_while(|i| Some((i, word(at, chain + (i - first))?)))
            .find(|(_, hash)| hash & 1 != 0)
            .map(|(i, _)| i + 1)
    }

    /// Where the call frame information the search table in segment `header`
    /// indexes is, and its size: through the entry of length 0 that ends
    /// it.
    fn frames_of(&self, header: &Segment) -> Option<(u64, u64)> {
        let data = bytes_at(self.data(), header.offset, header.filesz).ok()?;
        let deref = |a| self.word_at_address(a);
        let addr = eh_frame::hdr_frames(data, header.vaddr, self.class(), self.endian(), &deref)?;
        let start = self.address_to_offset(addr)?;
        let mut at = start;
        loop {
            let length = u64::from(read_u32(self.data(), at, self.endian())?);
            at += 4;
            let length = match length {
                0 => break,
                0xFFFF_FFFF => {
                    at += 8;
                    crate::read_u64(self.data(), at - 8, self.endian())?
                }
                n => n,
            };
            at = at.checked_add(length)?;
        }
        Some((addr, at - start))
    }

    /// `tables`, each within the segment it is loaded with, and what is left
    /// of the segments: section headers for them, by address, after the null
    /// one.
    fn lay_out(&self, mut tables: Vec<Found>) -> Vec<Section<'static>> {
        tables.sort_by_key(|t| t.addr);
        let mut loads: Vec<&Segment> = self
            .segments()
            .iter()
            .filter(|p| p.kind == SegmentType::LOAD && p.memsz > 0)
            .collect();
        loads.sort_by_key(|p| p.vaddr);
        let mut out = Vec::new();
        let mut links = Vec::new();
        let mut add = |section: Section<'static>, link: Link| {
            // (The null section is the first.)
            out.push(Section {
                index: out.len() + 1,
                ..section
            });
            links.push(link);
        };
        // The headers, which are in no section.
        let (_, header) = self.elf().header_range();
        let (start, size) = self.elf().program_headers_range();
        let headers = if start == header {
            start.saturating_add(size)
        } else {
            header
        };
        let mut tables = tables.into_iter().peekable();
        // (Segments and tables that overlap ones before are damage: only
        // what is past those counts.)
        let mut past = 0;
        for p in loads {
            let end = p.vaddr.saturating_add(p.memsz);
            let filled = p.vaddr.saturating_add(p.filesz.min(p.memsz));
            let mut at = p.vaddr.max(past);
            if p.offset == 0 {
                at = at.max(p.vaddr.saturating_add(headers));
            }
            let base = Section {
                index: 0,
                name: b"",
                name_offset: 0,
                kind: SectionType::PROGBITS,
                flags: flags(p),
                addr: 0,
                offset: 0,
                size: 0,
                link: 0,
                info: 0,
                addralign: 1,
                entsize: 0,
            };
            let place = |addr: u64, end: u64| Section {
                addr,
                offset: p.offset.saturating_add(addr - p.vaddr),
                size: end - addr,
                ..base
            };
            let rest = if p.flags & segment_flags::X != 0 {
                CODE
            } else if p.flags & segment_flags::W != 0 {
                WRITABLE
            } else {
                READ_ONLY
            };
            while let Some(t) = tables.next_if(|t| t.addr < filled) {
                if t.addr < at {
                    continue;
                }
                let next = tables.peek().map_or(filled, |n| n.addr.min(filled));
                let stop = t
                    .size
                    .map_or(next, |n| t.addr.saturating_add(n).min(filled));
                if stop == t.addr {
                    continue;
                }
                if at < t.addr {
                    let gap = place(at, t.addr);
                    if !self.is_padding(&gap) {
                        add(Section { name: rest, ..gap }, Link::None);
                    }
                }
                add(
                    Section {
                        name: t.name,
                        kind: t.kind,
                        entsize: t.entsize,
                        ..place(t.addr, stop)
                    },
                    t.link,
                );
                at = stop;
            }
            if at < filled {
                add(
                    Section {
                        name: rest,
                        ..place(at, filled)
                    },
                    Link::None,
                );
            }
            let zero = filled.max(at);
            if zero < end {
                add(
                    Section {
                        name: ZERO_FILL,
                        kind: SectionType::NOBITS,
                        ..place(zero, end)
                    },
                    Link::None,
                );
            }
            past = past.max(end);
        }
        let index = |name: &[u8]| {
            let found = out.iter().find(|s| s.name == name);
            found.map_or(0, |s| u32::try_from(s.index).unwrap_or(0))
        };
        let (symbols, strings) = (index(b".dynsym"), index(b".dynstr"));
        for (s, link) in out.iter_mut().zip(links) {
            s.link = match link {
                Link::None => 0,
                Link::Symbols => symbols,
                Link::Strings => strings,
            };
        }
        let null = Section {
            index: 0,
            name: b"",
            name_offset: 0,
            kind: SectionType::NULL,
            flags: 0,
            addr: 0,
            offset: 0,
            size: 0,
            link: 0,
            info: 0,
            addralign: 0,
            entsize: 0,
        };
        out.insert(0, null);
        out
    }

    /// Whether `gap` is what aligns the table after it: a few zeros.
    fn is_padding(&self, gap: &Section<'_>) -> bool {
        gap.size < 16
            && bytes_at(self.data(), gap.offset, gap.size).is_ok_and(|b| b.iter().all(|&b| b == 0))
    }
}

/// The flags of the sections in segment `p`.
fn flags(p: &Segment) -> u64 {
    let mut flags = section_flags::ALLOC;
    if p.flags & segment_flags::W != 0 {
        flags |= section_flags::WRITE;
    }
    if p.flags & segment_flags::X != 0 {
        flags |= section_flags::EXECINSTR;
    }
    flags
}
