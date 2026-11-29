//! Images read in place: [`ImageFile`].

use alloc::vec::Vec;

use turbonop_core::{Endian, Error, ErrorKind, Result, bytes_at};
use turbonop_elf::{
    Class, DynamicTag, Elf, FileKind, Header, MAX_ENTRIES, Machine, Note, Relocation, Section,
    SectionType, SegmentType, Symbol, eh_frame,
};

/// A program header (segment), normalized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub index: usize,
    pub kind: SegmentType,
    /// `PF_*` (`turbonop_elf::segment_flags`).
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub paddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

/// A dynamic section entry (`Elf*_Dyn`): its tag and value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dynamic {
    pub tag: DynamicTag,
    pub value: u64,
}

/// An ELF image (an executable, a shared object, or a core file: any ELF
/// file but a relocatable object), read in place: parsing reads only its
/// file header; everything else is read on demand.
#[derive(Clone, Copy, Debug)]
pub struct ImageFile<'data> {
    elf: Elf<'data>,
}

impl<'data> ImageFile<'data> {
    /// Reads an ELF image. Relocatable objects (`ET_REL`) are refused:
    /// they are `turbonop-elf-object`'s `ObjectFile`s.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        Self::new(Elf::parse(data)?)
    }

    /// The image `elf` is, unless it is a relocatable object.
    pub fn new(elf: Elf<'data>) -> Result<Self> {
        if elf.header().kind == FileKind::Relocatable {
            return Err(Error::new(
                ErrorKind::Unsupported,
                0x10,
                "a relocatable ELF object, not an image",
            ));
        }
        Ok(Self { elf })
    }

    /// What it shares with every ELF file: its header, sections, symbols,
    /// and notes.
    #[inline]
    pub fn elf(&self) -> &Elf<'data> {
        &self.elf
    }

    /// The file's bytes.
    #[inline]
    pub fn data(&self) -> &'data [u8] {
        self.elf.data()
    }

    /// The file header (see [`Elf::header`]).
    #[inline]
    pub fn header(&self) -> &Header {
        self.elf.header()
    }

    #[inline]
    pub fn class(&self) -> Class {
        self.elf.class()
    }

    #[inline]
    pub fn endian(&self) -> Endian {
        self.elf.endian()
    }

    /// The machine it is for.
    #[inline]
    pub fn machine(&self) -> Machine {
        self.elf.header().machine
    }

    /// The section at `index` (see [`Elf::section`]).
    #[inline]
    pub fn section(&self, index: usize) -> Option<Section<'data>> {
        self.elf.section(index)
    }

    /// Every section, in order (see [`Elf::sections`]).
    #[inline]
    pub fn sections(&self) -> impl Iterator<Item = Section<'data>> + '_ {
        self.elf.sections()
    }

    /// The section named `name`.
    #[inline]
    pub fn section_by_name(&self, name: &[u8]) -> Option<Section<'data>> {
        self.elf.section_by_name(name)
    }

    /// The bytes of a section (see [`Elf::section_data`]).
    #[inline]
    pub fn section_data(&self, s: &Section<'_>) -> &'data [u8] {
        self.elf.section_data(s)
    }

    /// The symbols of a symbol table section (see [`Elf::symbols`]).
    #[inline]
    pub fn symbols(&self, table: &Section<'data>) -> Vec<Symbol<'data>> {
        self.elf.symbols(table)
    }

    /// The symbols of `.symtab`, or else `.dynsym` (see
    /// [`Elf::all_symbols`]).
    #[inline]
    pub fn all_symbols(&self) -> Vec<Symbol<'data>> {
        self.elf.all_symbols()
    }

    /// The entries of a relocation section (see [`Elf::relocations`]).
    #[inline]
    pub fn relocations(&self, s: &Section<'_>) -> Vec<Relocation> {
        self.elf.relocations(s)
    }

    /// The notes in `data` (see [`Elf::notes`]).
    #[inline]
    pub fn notes(&self, data: &'data [u8]) -> Vec<Note<'data>> {
        self.elf.notes(data)
    }

    /// Each section's address, by its index: as its header says (an
    /// image's sections have theirs).
    pub fn section_addresses(&self) -> Vec<u64> {
        self.sections().map(|s| s.addr).collect()
    }

    /// The program header at `index`.
    pub fn segment(&self, index: usize) -> Option<Segment> {
        let h = self.elf.header();
        if index as u64 >= u64::from(h.phnum) || h.phoff == 0 {
            return None;
        }
        let entsize = u64::from(h.phentsize);
        let min = match h.class {
            Class::Elf32 => 32,
            Class::Elf64 => 56,
        };
        if entsize < min {
            return None;
        }
        let at = h.phoff.checked_add((index as u64).checked_mul(entsize)?)?;
        let u32_at = |o: u64| self.elf.u32_at(at, o);
        let word_at = |o: u64| self.elf.word_at(at, o);
        Some(match h.class {
            Class::Elf32 => Segment {
                index,
                kind: SegmentType(u32_at(0)?),
                offset: word_at(4)?,
                vaddr: word_at(8)?,
                paddr: word_at(12)?,
                filesz: word_at(16)?,
                memsz: word_at(20)?,
                flags: u32_at(24)?,
                align: word_at(28)?,
            },
            Class::Elf64 => Segment {
                index,
                kind: SegmentType(u32_at(0)?),
                flags: u32_at(4)?,
                offset: word_at(8)?,
                vaddr: word_at(16)?,
                paddr: word_at(24)?,
                filesz: word_at(32)?,
                memsz: word_at(40)?,
                align: word_at(48)?,
            },
        })
    }

    /// Every program header, in order.
    pub fn segments(&self) -> impl Iterator<Item = Segment> + '_ {
        let n = u64::from(self.elf.header().phnum).min(MAX_ENTRIES) as usize;
        (0..n).map_while(|i| self.segment(i))
    }

    /// The GNU build ID (`NT_GNU_BUILD_ID`), from a note section or (an
    /// image whose section headers are gone) a note segment.
    pub fn build_id(&self) -> Option<&'data [u8]> {
        self.elf.build_id().or_else(|| {
            self.segments()
                .filter(|p| p.kind == SegmentType::NOTE)
                .find_map(|p| {
                    self.elf
                        .build_id_in(bytes_at(self.data(), p.offset, p.filesz).ok()?)
                })
        })
    }

    /// The addresses a relative relocation section (`SHT_RELR`) patches:
    /// each an address word the loader adds the load bias to. Bounded: at
    /// most 2^24 entries are read.
    pub fn relr(&self, s: &Section<'_>) -> Vec<u64> {
        let mut out = Vec::new();
        if s.kind != SectionType::RELR && s.kind != SectionType::ANDROID_RELR {
            return out;
        }
        let w = self.class().word_size();
        let bits = w * 8;
        let count = (s.size / w).min(MAX_ENTRIES);
        let mut base = 0u64;
        for i in 0..count {
            let Some(entry) = self.elf.word_at(s.offset, i * w) else {
                break;
            };
            if entry & 1 == 0 {
                // An address; the next bitmap starts after it.
                out.push(entry);
                base = entry.wrapping_add(w);
            } else {
                // A bitmap of the next (bits - 1) words.
                for bit in 1..bits {
                    if entry >> bit & 1 != 0 {
                        out.push(base.wrapping_add((bit - 1) * w));
                    }
                }
                base = base.wrapping_add((bits - 1) * w);
            }
            if out.len() as u64 > MAX_ENTRIES {
                break;
            }
        }
        out
    }

    /// The dynamic section's entries (`SHT_DYNAMIC`, else `PT_DYNAMIC`),
    /// through the first `DT_NULL`.
    pub fn dynamic(&self) -> Vec<Dynamic> {
        let w = self.class().word_size();
        let (offset, size) = match self.sections().find(|s| s.kind == SectionType::DYNAMIC) {
            Some(s) if s.has_file_data() => (s.offset, s.size),
            _ => match self.segments().find(|p| p.kind == SegmentType::DYNAMIC) {
                Some(p) => (p.offset, p.filesz),
                None => return Vec::new(),
            },
        };
        let mut out = Vec::new();
        let count = (size / (2 * w)).min(MAX_ENTRIES);
        for i in 0..count {
            let (Some(tag), Some(value)) = (
                self.elf.word_at(offset, i * 2 * w),
                self.elf.word_at(offset, i * 2 * w + w),
            ) else {
                break;
            };
            let tag = DynamicTag(tag);
            if tag == DynamicTag::NULL {
                break;
            }
            out.push(Dynamic { tag, value });
        }
        out
    }

    /// The word at virtual address `addr` (for indirect pointers).
    pub fn word_at_vaddr(&self, addr: u64) -> Option<u64> {
        self.elf.word_at(self.vaddr_to_offset(addr)?, 0)
    }

    /// The FDEs of `.eh_frame` (if `s` is it), with the functions they
    /// describe.
    pub fn eh_frame(&self, s: &Section<'_>) -> Vec<eh_frame::Entry> {
        let deref = |a| self.word_at_vaddr(a);
        eh_frame::fdes(
            self.section_data(s),
            s.addr,
            self.class(),
            self.endian(),
            &deref,
        )
    }

    /// The search table entries of `.eh_frame_hdr` (if `s` is it), with
    /// the functions they index.
    pub fn eh_frame_hdr(&self, s: &Section<'_>) -> Vec<eh_frame::Entry> {
        let deref = |a| self.word_at_vaddr(a);
        eh_frame::hdr_entries(
            self.section_data(s),
            s.addr,
            self.class(),
            self.endian(),
            &deref,
        )
    }

    /// The file offset of virtual address `addr`, through the `PT_LOAD`
    /// segments.
    pub fn vaddr_to_offset(&self, addr: u64) -> Option<u64> {
        self.segments().find_map(|p| {
            (p.kind == SegmentType::LOAD && addr >= p.vaddr && addr - p.vaddr < p.filesz)
                .then(|| p.offset + (addr - p.vaddr))
        })
    }
}
