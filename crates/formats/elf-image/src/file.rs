//! Images read in place: [`ImageFile`].

use alloc::vec::Vec;

use turbonop_core::{Endian, Error, ErrorKind, Result, bytes_at, read_at};
use turbonop_elf::{
    Class, DynamicTag, Elf, FileType, GnuProperties, Header, MAX_ENTRIES, Machine, Note,
    Relocation, Section, SectionType, SegmentType, Symbol, eh_frame, raw,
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
/// file but a relocatable object), read in place: parsing reads its file
/// header and decodes its section and program headers; the tables they
/// locate are read on demand.
#[derive(Clone, Debug)]
pub struct ImageFile<'data> {
    pub(crate) elf: Elf<'data>,
    segments: Vec<Segment>,
    /// See [`ImageFile::sections_inferred`].
    pub(crate) inferred: bool,
}

impl<'data> ImageFile<'data> {
    /// Reads an ELF image. Relocatable objects (`ET_REL`) are refused:
    /// they are `turbonop-elf-object`'s `ObjectFile`s.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        Self::new(Elf::parse(data)?)
    }

    /// The image `elf` is, unless it is a relocatable object.
    pub fn new(elf: Elf<'data>) -> Result<Self> {
        if elf.header().kind == FileType::Relocatable {
            return Err(Error::new(
                ErrorKind::Unsupported,
                0x10,
                "a relocatable ELF object, not an image",
            ));
        }
        let segments = read_segments(&elf);
        Ok(Self {
            elf,
            segments,
            inferred: false,
        })
    }

    /// The image `elf` is, or, if it is a relocatable object, `elf` back:
    /// for a reader of either kind, which holds `elf` and, of an image,
    /// its program headers (nothing copied):
    ///
    /// ```
    /// # use turbonop_elf::Elf;
    /// # use turbonop_elf_image::ImageFile;
    /// # fn read(data: &[u8]) -> turbonop_core::Result<()> {
    /// let file = ImageFile::from_elf(Elf::parse(data)?);
    /// let (elf, image) = match &file {
    ///     Ok(image) => (image.elf(), Some(image)),
    ///     Err(object) => (object, None),
    /// };
    /// # let _ = (elf, image);
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_elf(elf: Elf<'data>) -> core::result::Result<Self, Elf<'data>> {
        if elf.header().kind == FileType::Relocatable {
            return Err(elf);
        }
        let segments = read_segments(&elf);
        Ok(Self {
            elf,
            segments,
            inferred: false,
        })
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
    pub fn section(&self, index: usize) -> Option<&Section<'data>> {
        self.elf.section(index)
    }

    /// Every section, in order (see [`Elf::sections`]).
    #[inline]
    pub fn sections(&self) -> &[Section<'data>] {
        self.elf.sections()
    }

    /// The section named `name`.
    #[inline]
    pub fn section_by_name(&self, name: &[u8]) -> Option<&Section<'data>> {
        self.elf.section_by_name(name)
    }

    /// The bytes of a section (see [`Elf::section_data`]).
    #[inline]
    pub fn section_data(&self, s: &Section<'_>) -> &'data [u8] {
        self.elf.section_data(s)
    }

    /// The symbols of a symbol table section (see [`Elf::symbols_in`]).
    #[inline]
    pub fn symbols_in(&self, table: &Section<'data>) -> Vec<Symbol<'data>> {
        self.elf.symbols_in(table)
    }

    /// The symbols of `.symtab`, or else `.dynsym` (see
    /// [`Elf::symbols`]).
    #[inline]
    pub fn symbols(&self) -> Vec<Symbol<'data>> {
        self.elf.symbols()
    }

    /// The entries of a relocation section (see [`Elf::relocations_in`]).
    #[inline]
    pub fn relocations_in(&self, s: &Section<'_>) -> Vec<Relocation> {
        self.elf.relocations_in(s)
    }

    /// The notes in `data` (see [`Elf::notes_in`]).
    #[inline]
    pub fn notes_in(&self, data: &'data [u8]) -> Vec<Note<'data>> {
        self.elf.notes_in(data)
    }

    /// Each section's address, by its index: as its header says (an
    /// image's sections have theirs).
    pub fn section_addresses(&self) -> Vec<u64> {
        self.sections().iter().map(|s| s.addr).collect()
    }

    /// The program header at `index`.
    #[inline]
    pub fn segment(&self, index: usize) -> Option<&Segment> {
        self.segments.get(index)
    }

    /// Every program header, in order, as far as the program header table
    /// can be read: decoded once, at parse.
    #[inline]
    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// The GNU build ID (`NT_GNU_BUILD_ID`), from a note section or (an
    /// image whose section headers are gone) a note segment.
    pub fn build_id(&self) -> Option<&'data [u8]> {
        self.elf.build_id().or_else(|| {
            self.segments()
                .iter()
                .filter(|p| p.kind == SegmentType::NOTE)
                .find_map(|p| {
                    self.elf
                        .build_id_in(bytes_at(self.data(), p.offset, p.filesz).ok()?)
                })
        })
    }

    /// The GNU properties, as a loader reads them: from the property
    /// segment, else the note segments (an image without segments: from
    /// its note sections).
    pub fn gnu_properties(&self) -> GnuProperties {
        let of = |kind: SegmentType| {
            self.segments()
                .iter()
                .filter(|p| p.kind == kind)
                .filter_map(|p| bytes_at(self.data(), p.offset, p.filesz).ok())
                .map(|d| self.elf.gnu_properties_in(d))
                .fold(GnuProperties::default(), GnuProperties::or)
        };
        let property = of(SegmentType::GNU_PROPERTY);
        if property != GnuProperties::default() {
            return property;
        }
        let notes = of(SegmentType::NOTE);
        if notes == GnuProperties::default() && self.segments().is_empty() {
            return self.elf.gnu_properties();
        }
        notes
    }

    /// The bytes the segment `p` has in the file (`None`: past its end).
    pub fn segment_data(&self, p: &Segment) -> Option<&'data [u8]> {
        bytes_at(self.data(), p.offset, p.filesz).ok()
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

    /// Whether it is a position-independent program: a shared object by its
    /// type, it names its loader, or, linked statically, says so in
    /// `DT_FLAGS_1`.
    pub fn is_position_independent_program(&self) -> bool {
        self.header().kind == turbonop_elf::FileType::SharedObject
            && (self
                .segments()
                .iter()
                .any(|s| s.kind == SegmentType::INTERP)
                || self.dynamic().iter().any(|d| {
                    d.tag == DynamicTag::FLAGS_1
                        && d.value & turbonop_elf::dynamic_flags_1::PIE != 0
                }))
    }

    /// The dynamic section's entries (`SHT_DYNAMIC`, else `PT_DYNAMIC`),
    /// through the first `DT_NULL`.
    pub fn dynamic(&self) -> Vec<Dynamic> {
        let w = self.class().word_size();
        let (offset, size) = match self
            .sections()
            .iter()
            .find(|s| s.kind == SectionType::DYNAMIC)
        {
            Some(s) if s.has_file_data() => (s.offset, s.size),
            _ => match self
                .segments()
                .iter()
                .find(|p| p.kind == SegmentType::DYNAMIC)
            {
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

    /// The string at `offset` in the dynamic string table (`DT_STRTAB`'s,
    /// as the loader finds it: through the segments), to its NUL or the
    /// file's end; `None` without one, or past the file. (`dynamic`: its
    /// dynamic section's entries, [`ImageFile::dynamic`].)
    pub fn dynamic_string(&self, dynamic: &[Dynamic], offset: u64) -> Option<&'data [u8]> {
        let table = dynamic.iter().find(|d| d.tag == DynamicTag::STRTAB)?;
        let at = self
            .address_to_offset(table.value)?
            .checked_add(offset)
            .and_then(|o| usize::try_from(o).ok())?;
        let bytes = self.data().get(at..)?;
        bytes.split(|&b| b == 0).next()
    }

    /// The libraries it needs (`DT_NEEDED`), in order: each name as the
    /// dynamic string table has it (empty ones left out).
    pub fn needed(&self) -> Vec<&'data [u8]> {
        let dynamic = self.dynamic();
        dynamic
            .iter()
            .filter(|d| d.tag == DynamicTag::NEEDED)
            .filter_map(|d| self.dynamic_string(&dynamic, d.value))
            .filter(|n| !n.is_empty())
            .collect()
    }

    /// The word at virtual address `addr` (for indirect pointers).
    pub fn word_at_address(&self, addr: u64) -> Option<u64> {
        self.elf.word_at(self.address_to_offset(addr)?, 0)
    }

    /// The FDEs of `.eh_frame` (if `s` is it), with the functions they
    /// describe.
    pub fn eh_frame(&self, s: &Section<'_>) -> Vec<eh_frame::Entry> {
        let deref = |a| self.word_at_address(a);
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
        let deref = |a| self.word_at_address(a);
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
    pub fn address_to_offset(&self, addr: u64) -> Option<u64> {
        self.segments().iter().find_map(|p| {
            (p.kind == SegmentType::LOAD && addr >= p.vaddr && addr - p.vaddr < p.filesz)
                .then(|| p.offset + (addr - p.vaddr))
        })
    }
}

/// The program headers of `elf`, in order, as far as they can be read (at
/// most [`MAX_ENTRIES`]).
fn read_segments(elf: &Elf<'_>) -> Vec<Segment> {
    let h = elf.header();
    let min = match h.class {
        Class::Elf32 => size_of::<raw::ProgramHeader32>(),
        Class::Elf64 => size_of::<raw::ProgramHeader64>(),
    } as u64;
    let entsize = u64::from(h.phentsize);
    if h.phoff == 0 || entsize < min {
        return Vec::new();
    }
    let data = elf.data();
    let count = u64::from(h.phnum).min(MAX_ENTRIES);
    // (No more than the file can hold: a hostile count is no allocation.)
    let room = (data.len() as u64).saturating_sub(h.phoff) / entsize;
    let mut out = Vec::with_capacity(usize::try_from(count.min(room + 1)).unwrap_or(0));
    let e = h.endian;
    for index in 0..count {
        let Some(at) = index
            .checked_mul(entsize)
            .and_then(|o| h.phoff.checked_add(o))
        else {
            break;
        };
        let Ok(index) = usize::try_from(index) else {
            break;
        };
        let segment = match h.class {
            Class::Elf32 => read_at::<raw::ProgramHeader32>(data, at).map(|p| Segment {
                index,
                kind: SegmentType(p.kind.get(e)),
                flags: p.flags.get(e),
                offset: u64::from(p.offset.get(e)),
                vaddr: u64::from(p.vaddr.get(e)),
                paddr: u64::from(p.paddr.get(e)),
                filesz: u64::from(p.filesz.get(e)),
                memsz: u64::from(p.memsz.get(e)),
                align: u64::from(p.align.get(e)),
            }),
            Class::Elf64 => read_at::<raw::ProgramHeader64>(data, at).map(|p| Segment {
                index,
                kind: SegmentType(p.kind.get(e)),
                flags: p.flags.get(e),
                offset: p.offset.get(e),
                vaddr: p.vaddr.get(e),
                paddr: p.paddr.get(e),
                filesz: p.filesz.get(e),
                memsz: p.memsz.get(e),
                align: p.align.get(e),
            }),
        };
        let Ok(segment) = segment else { break };
        out.push(segment);
    }
    out
}
