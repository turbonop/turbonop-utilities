//! bloaty's data sources for Mach-O files: executables, dylibs, bundles,
//! objects, and universal files of them.
//!
//! What the sources are is bloaty's (`macho.cc`), but where the last
//! paragraph says otherwise; what is common to every format is in
//! [`crate::builder`]:
//!
//! - The base map is the `segments` source: each segment by name (`__TEXT`,
//!   which has the headers it loads; one with no access, `__PAGEZERO`, only
//!   in the file); the Mach header and load commands no segment loads (an
//!   object's) as `[Mach-O Headers]`; the link-edit tables
//!   the load commands locate (`Symbol Table`, `String Table`, `Rebase
//!   Info`, `Chained Fixups`, `Code Signature`, ...); then the fallbacks.
//! - `sections` names each section `__TEXT,__text`, with the same headers
//!   and link-edit tables.
//! - `symbols` (and `fullsymbols`, `rawsymbols`) charges each symbol from
//!   its address to the next symbol's (or its section's end), and the
//!   symbol table entries and names, its `__eh_frame` FDE, and its LSDA to the
//!   symbol they describe.
//! - `symbols`, `compileunits`, and `inlines` then charge data no symbol
//!   covers (string literals in `__cstring`, constants, jump tables) to
//!   whoever has the code that refers to it, found by disassembling each
//!   code symbol's extent (x86-64 and ARM64; see [`turbonop_listing::disasm`]), as
//!   bloaty does for ELF only.
//! - Every source falls back to `[__TEXT,__text]`, `[__TEXT]`, and
//!   `[Unmapped]`.
//! - `archs` names each image of a universal file by its architecture.
//! - Static libraries (`.a`, possibly universal) are read member by member:
//!   the archive's own structures are `[AR Headers]` and `[AR Symbol
//!   Table]`, `armembers` names each member, and each member's addresses
//!   are moved to their own range (member *i* at `i << 40`), as bloaty does
//!   for ELF objects, so that they don't collide. So are those of a universal
//!   file's images, but one's.
//!
//! Where bloaty is wrong we are not: big-endian files are read (bloaty
//! refuses them); a universal file's whole header table is
//! `[Mach-O Headers]` (bloaty labels only its first 8 bytes), and each of its
//! images has its own memory (bloaty mixes them); a symbol's
//! extent stops at its section's end; an object's sections are named by
//! their own segment names (bloaty gives `,__text`, from the objects'
//! single unnamed segment), and so are its `segments`; the assembler's
//! labels for sections (`ltmp0`) aren't symbols; `armembers` gives the
//! file's name (bloaty refuses the source); a symbol defined in a section at address 0 (the
//! first function of an object) is kept (bloaty drops every symbol at 0,
//! meaning to drop undefined ones); where symbols share an address, a real
//! name wins over an assembler-private label (`l_.str`); and static
//! libraries are read as Mach-O (bloaty reads them as ELF archives, every member `[AR Non-ELF
//! Member File]`).

use turbonop_archive::{Archive, MemberKind};
use turbonop_core::{Error, ErrorKind, Result};
use turbonop_demangle::itanium::Demangler;
use turbonop_macho::{
    LoadCommand, LoadCommandType, Section, SectionType, Segment, section_flags, vm_protection,
};
use turbonop_macho::{MachO, SliceChoice, fat_archs, fat_header_size, fat_slice, is_fat};

use crate::attached::Attached;
use crate::bitcode_member::{self, BitcodeMember};
use crate::builder::{
    self, Architecture, At, Entry, Extent, Format, Image, Input, Loaded, Name, Part, Place, Symbol,
};
use crate::crates::Crates;
use crate::dwarf_units::{DwarfInput, DwarfSection};
use crate::elf::{AR_HEADERS, AR_SYMBOLS};
use crate::sources::{Maps, Source};

pub const MACHO_HEADERS: &str = "[Mach-O Headers]";
/// The bytes between the sections of an object, whose segment has no name.
pub const SECTION_ALIGNMENT: &str = "[Section Alignment]";
pub const AR_NON_MACHO: &str = "[AR Non-Mach-O Member File]";

/// Whether `data` is a Mach-O file, a static library whose first member
/// file is one, or a universal file of them.
pub fn is_macho_input(data: &[u8]) -> bool {
    turbonop_macho::is_macho(data) || is_fat(data) || is_macho_archive(data)
}

fn is_macho_archive(data: &[u8]) -> bool {
    bitcode_member::first_native(data).is_some_and(turbonop_macho::is_macho)
}

/// One image: the whole file, a slice of a universal one, or a member of
/// a static library (in either).
struct MachFile<'d> {
    m: MachO<'d>,
    /// Where it starts in the input.
    offset: u64,
    /// Added to its addresses in the maps: nonzero for archive members and
    /// all but one of a universal file's images, which would otherwise
    /// overlap.
    vm: u64,
    /// Its archive member name, if it is one.
    member: Option<String>,
    /// Its image in the separate debug file (a dSYM or another).
    debug: Option<MachO<'d>>,
}

impl MachFile<'_> {
    /// An address of the image, as a map address.
    fn addr(&self, a: u64) -> u64 {
        a.saturating_add(self.vm)
    }

    /// A file range of the image, clamped to it, as input offsets.
    fn range(&self, at: u64, size: u64) -> (u64, u64) {
        let len = self.m.data().len() as u64;
        let s = at.min(len);
        (self.offset + s, self.offset + s + size.min(len - s))
    }

    /// A section's bytes, as input offsets: of what its segment has. (A
    /// dSYM's sections are its image's, at an offset of 0, and only their
    /// segments say that their contents are not in it.)
    fn section_bytes(&self, seg: &Segment<'_>, s: &Section<'_>) -> (u64, u64) {
        let start = u64::from(s.offset).max(seg.fileoff);
        let end = u64::from(s.offset).saturating_add(s.file_size());
        let end = end.min(seg.fileoff.saturating_add(seg.filesize));
        self.range(start, end.saturating_sub(start))
    }

    /// Its memory: from its first segment to the end of its last (start,
    /// end, in the maps).
    fn memory(&self) -> (u64, u64) {
        let segments = self.m.segments();
        let start = segments.iter().map(|s| s.vmaddr).min().unwrap_or(0);
        let end = segments
            .iter()
            .map(|s| s.vmaddr.saturating_add(s.vmsize))
            .max();
        (self.addr(start), self.addr(end.unwrap_or(0)))
    }

    /// Its headers, and its segments or sections: bloaty's
    /// `ParseLoadCommands` (or, for [`By::HeadersOnly`], just the header
    /// overhead `ForEachLoadCommand` adds).
    fn commands(&self, by: By, add: &mut dyn FnMut(&str, Extent)) {
        let m = &self.m;
        let segments = m.segments();
        // (A segment has all of its bytes, the headers if they are in it.)
        if by == By::Segments {
            for seg in segments {
                self.segment(seg, by, add);
            }
        }
        add(MACHO_HEADERS, (None, self.range(0, m.header().size)));
        for lc in m.load_commands() {
            match lc.cmd {
                _ if by == By::HeadersOnly => {}
                LoadCommandType::SEGMENT | LoadCommandType::SEGMENT_64 => {
                    if by == By::Sections
                        && let Some(seg) = segments.iter().find(|s| s.command == lc.index)
                    {
                        self.segment(seg, by, add);
                    }
                }
                _ => {
                    for (name, at, size) in self.linked_tables(lc) {
                        add(name, (None, self.range(at, size)));
                    }
                }
            }
            let command = self.range(lc.offset, u64::from(lc.size));
            add(MACHO_HEADERS, (None, command));
        }
    }

    fn segment(&self, seg: &Segment<'_>, by: By, add: &mut dyn FnMut(&str, Extent)) {
        let unmapped = seg.maxprot == vm_protection::VM_PROT_NONE;
        if by == By::Segments && !seg.name.is_empty() {
            let memory = (!unmapped).then(|| (self.addr(seg.vmaddr), seg.vmsize));
            let bytes = self.range(seg.fileoff, seg.filesize);
            add(&String::from_utf8_lossy(seg.name), (memory, bytes));
            return;
        }
        for s in &seg.sections {
            let (name, unmapped) = if by == By::Segments {
                // An object's one segment has no name: its sections'
                // segments, as they will be linked.
                (String::from_utf8_lossy(s.segname).into_owned(), false)
            } else {
                (section_label(seg.name, s), unmapped)
            };
            let memory = (!unmapped).then(|| (self.addr(s.addr), s.size));
            let bytes = self.section_bytes(seg, s);
            add(&name, (memory, bytes));
        }
    }

    /// The link-edit tables a load command locates: each one's name, where
    /// it is, and its size.
    fn linked_tables(&self, lc: &LoadCommand<'_>) -> Vec<(&'static str, u64, u64)> {
        let m = &self.m;
        let table = |name, at: u32, size: u64| (name, u64::from(at), size);
        match lc.cmd {
            LoadCommandType::DYLD_INFO | LoadCommandType::DYLD_INFO_ONLY => {
                let Some(info) = turbonop_macho_image::DyldInfo::read(m, lc) else {
                    return Vec::new();
                };
                [
                    (info.rebase, "Rebase Info"),
                    (info.bind, "Binding Info"),
                    (info.weak_bind, "Weak Binding Info"),
                    (info.lazy_bind, "Lazy Binding Info"),
                    (info.export, "Export Info"),
                ]
                .map(|((at, size), name)| table(name, at, u64::from(size)))
                .to_vec()
            }
            LoadCommandType::SYMTAB => {
                let Some(st) = m.symtab() else {
                    return Vec::new();
                };
                let symbols = u64::from(st.nsyms) * m.nlist_size();
                vec![
                    table("Symbol Table", st.symoff, symbols),
                    table("String Table", st.stroff, u64::from(st.strsize)),
                ]
            }
            LoadCommandType::DYSYMTAB => {
                let Some(d) = m.dysymtab() else {
                    return Vec::new();
                };
                // bloaty sizes the module table with 64-bit entries,
                // whatever the image.
                let module = if m.header().is64 { 56 } else { 52 };
                [
                    (d.tocoff, d.ntoc, 8, "Table of Contents"),
                    (d.modtaboff, d.nmodtab, module, "Module Table"),
                    (d.extrefsymoff, d.nextrefsyms, 4, "Referenced Symbol Table"),
                    (
                        d.indirectsymoff,
                        d.nindirectsyms,
                        4,
                        "Indirect Symbol Table",
                    ),
                    (d.extreloff, d.nextrel, 8, "External Relocation Entries"),
                    (d.locreloff, d.nlocrel, 8, "Local Relocation Entries"),
                ]
                .map(|(at, n, size, name)| table(name, at, u64::from(n) * size))
                .to_vec()
            }
            cmd => {
                let name = match cmd {
                    LoadCommandType::CODE_SIGNATURE => "Code Signature",
                    LoadCommandType::SEGMENT_SPLIT_INFO => "Segment Split Info",
                    LoadCommandType::FUNCTION_STARTS => "Function Start Addresses",
                    LoadCommandType::DATA_IN_CODE => "Table of Non-instructions",
                    LoadCommandType::DYLIB_CODE_SIGN_DRS => "Code Signing DRs",
                    LoadCommandType::LINKER_OPTIMIZATION_HINT => "Optimization Hints",
                    LoadCommandType::DYLD_CHAINED_FIXUPS => "Chained Fixups",
                    LoadCommandType::DYLD_EXPORTS_TRIE => "Exports Trie",
                    _ => return Vec::new(),
                };
                let data = m.linkedit_data(lc);
                data.map(|(at, size)| table(name, at, u64::from(size)))
                    .into_iter()
                    .collect()
            }
        }
    }

    /// bloaty's `AddMachOFallback`.
    fn fallback(&self, add: &mut dyn FnMut(&str, Extent)) {
        for seg in self.m.segments() {
            if seg.maxprot == vm_protection::VM_PROT_NONE {
                continue;
            }
            for s in &seg.sections {
                let name = format!("[{}]", section_label(seg.name, s));
                let bytes = self.section_bytes(seg, s);
                add(&name, (Some((self.addr(s.addr), s.size)), bytes));
            }
            // (Between an object's sections: what aligns them.)
            let name = if seg.name.is_empty() {
                SECTION_ALIGNMENT.to_string()
            } else {
                format!("[{}]", String::from_utf8_lossy(seg.name))
            };
            let bytes = self.range(seg.fileoff, seg.filesize);
            add(&name, (Some((self.addr(seg.vmaddr), seg.vmsize)), bytes));
        }
    }
}

/// How [`MachFile::commands`] names what they locate.
#[derive(Clone, Copy, PartialEq, Eq)]
enum By {
    Segments,
    Sections,
    /// Only the headers.
    HeadersOnly,
}

/// Whether a section holds code.
fn is_code(s: &Section<'_>) -> bool {
    s.flags & (section_flags::S_ATTR_PURE_INSTRUCTIONS | section_flags::S_ATTR_SOME_INSTRUCTIONS)
        != 0
}

/// The section of `m` that `address` is in.
fn section_at<'a, 'd>(m: &'a MachO<'d>, address: u64) -> Option<&'a Section<'d>> {
    let mut sections = m.sections().iter();
    sections.find(|s| address >= s.addr && address - s.addr < s.size)
}

/// What the symbol table of `m` names.
fn symbols_of<'d>(m: &MachO<'d>) -> Vec<Symbol<'d>> {
    use turbonop_macho::nlist;
    extents(m)
        .into_iter()
        .map(|(s, end)| Symbol {
            // (The assembler's label for a section's start names nothing:
            // `ltmp14` would be a section of debug data.)
            name: if is_section_label(s.name) {
                Name::None
            } else {
                Name::Raw(s.name.into())
            },
            place: Place::Memory(s.n_value, end),
            address: Some(s.n_value),
            is_function: section_at(m, s.n_value).is_some_and(is_code),
            strong: s.n_type & (nlist::N_EXT | nlist::N_PEXT) != 0
                && s.n_desc & nlist::N_WEAK_DEF == 0,
        })
        .collect()
}

impl<'d> Image<'d> for MachFile<'d> {
    fn data(&self) -> &'d [u8] {
        self.m.data()
    }

    fn is_wide(&self) -> bool {
        self.m.header().is64
    }

    fn symbols(&self) -> Vec<Symbol<'d>> {
        symbols_of(&self.m)
    }

    fn is_stripped(&self) -> bool {
        self.member.is_none() && stripped(&self.m)
    }

    fn debug_symbols(&self) -> Option<Vec<Symbol<'d>>> {
        self.debug.as_ref().map(symbols_of)
    }

    fn abi_name<'n>(&self, name: &'n [u8]) -> &'n [u8] {
        name.strip_prefix(b"_").unwrap_or(name)
    }

    fn loaded(&self) -> Vec<Loaded> {
        self.m
            .sections()
            .iter()
            .map(|s| Loaded {
                start: s.addr,
                end: s.addr.saturating_add(s.size),
                is_pointers: matches!(
                    s.kind(),
                    SectionType::NON_LAZY_SYMBOL_POINTERS | SectionType::LAZY_SYMBOL_POINTERS
                ),
            })
            .collect()
    }

    fn bytes(&self, start: u64, end: u64) -> Option<&'d [u8]> {
        let section = section_at(&self.m, start)?;
        let at = u64::from(section.offset) + (start - section.addr);
        let (from, to) = (at, at.checked_add(end.checked_sub(start)?)?);
        let data = self.m.data();
        data.get(usize::try_from(from).ok()?..usize::try_from(to).ok()?)
    }

    /// The symbol table's entries, and their names; and each function's
    /// exception data.
    fn entries(&self, add: &mut dyn FnMut(Entry)) {
        if self.member.is_none() {
            builder::descriptions(self.data(), add);
        }
        let Some(st) = self.m.symtab() else { return };
        for s in self.m.symbols().iter().filter(|s| is_defined(s)) {
            let of_section = is_section_label(s.name);
            let mut entry = |at, size| {
                add(Entry {
                    of_section,
                    ..Entry::new(At::Memory(s.n_value), at, size)
                });
            };
            let size = self.m.nlist_size();
            entry(u64::from(st.symoff) + s.index as u64 * size, size);
            // (The name, and its terminator.)
            let name_at = u64::from(st.stroff) + u64::from(s.strx);
            entry(name_at, s.name.len() as u64 + 1);
        }
    }

    fn dwarf(&self, offset: u64, moved: u64) -> Vec<DwarfInput<'_>> {
        // (A debug file's bytes are not the input's to charge.)
        let debug = self.debug.iter().map(|d| (d, None));
        debug
            .chain([(&self.m, Some(offset))])
            .map(|(m, in_input)| DwarfInput {
                endian: m.endian(),
                sections: dwarf_sections(m, in_input),
                code_at: None,
                moved,
                first_section: first_section(&self.m),
                thread_storage: Some(0),
                data_at: Vec::new(),
                elf: None,
            })
            .collect()
    }
}

/// The DWARF sections of `m`; `in_input`: where it starts in the input, if
/// it is in it.
fn dwarf_sections<'d>(m: &MachO<'d>, in_input: Option<u64>) -> Vec<DwarfSection<'d>> {
    let mut out: Vec<DwarfSection<'d>> = Vec::new();
    for s in m.sections() {
        let start = s.offset as usize;
        let Some((name, gnu)) =
            turbonop_debuginfo::decompress::debug_name(s.sectname, b"__debug_", b"__zdebug_")
        else {
            continue;
        };
        let size = usize::try_from(s.file_size()).unwrap_or(usize::MAX);
        let Some(bytes) = m.data().get(start..start.saturating_add(size)) else {
            continue;
        };
        if gnu {
            // Compressed: not the file's bytes to charge.
            if let Some(d) = turbonop_debuginfo::decompress::gnu_zdebug(bytes) {
                out.push((name, d.into(), None));
            }
        } else {
            let at = in_input.map(|offset| offset + u64::from(s.offset));
            out.push((name, bytes.into(), at));
        }
    }
    out
}

/// A Mach-O file, a static library of them, or a universal file of either.
#[derive(Default)]
struct MachInput<'d> {
    images: Vec<MachFile<'d>>,
    /// The bitcode among a static library's members.
    bitcode: Vec<BitcodeMember<'d>>,
    /// A universal file's header table's size.
    fat_header: Option<u64>,
    /// Each architecture's part of the input: (offset, size, name), and its
    /// images (first, and one past the last).
    slices: Vec<(u64, u64, String, (usize, usize))>,
    /// Archive structures: (offset, size, label name).
    archive: Vec<(u64, u64, &'static str)>,
}

impl MachInput<'_> {
    fn commands(&self, by: By, add: &mut dyn FnMut(&str, Extent)) {
        if let Some(n) = self.fat_header {
            add(MACHO_HEADERS, (None, (0, n)));
        }
        for i in &self.images {
            i.commands(by, add);
        }
    }

    fn fallback(&self, add: &mut dyn FnMut(&str, Extent)) {
        for i in &self.images {
            i.fallback(add);
        }
    }
}

impl<'d> Format<'d> for MachInput<'d> {
    fn parts(&self, part: Part, add: &mut dyn FnMut(&str, Extent)) {
        self.bitcode.iter().for_each(|b| b.parts(part, add));
        match part {
            Part::Archive => {
                for &(at, size, name) in &self.archive {
                    add(name, (None, (at, at.saturating_add(size))));
                }
            }
            Part::Segments => {
                self.commands(By::Segments, add);
                self.fallback(add);
            }
            Part::Unsegmented => {}
            Part::Sections => self.commands(By::Sections, add),
            Part::Headers => self.commands(By::HeadersOnly, add),
            Part::Fallback => self.fallback(add),
        }
    }

    fn attached(&self) -> Option<Attached> {
        let [image] = self.images.as_slice() else {
            return None;
        };
        if image.member.is_some() || image.offset != 0 {
            return None;
        }
        let m = &image.m;
        let data = m.sections().iter().filter(|s| s.sectname == b"__data");
        let places = data.map(|s| {
            let start = u64::from(s.offset);
            start..start.saturating_add(s.file_size())
        });
        let attached = Attached::find(m.data(), places)?;
        // (The string table's own end: its last name's, and the zeros linkers
        // put after it for a size that is a multiple of 8.)
        let strings = m.symtab().map_or(0, |t| u64::from(t.stroff));
        let names = m.symbols().into_iter();
        let names = names.map(|s| u64::from(s.strx) + s.name.len() as u64 + 1);
        let end = strings.saturating_add(names.max().unwrap_or(0).div_ceil(8) * 8);
        Some(attached.in_image(end))
    }

    fn inputs(&self) -> Vec<Input<'_, 'd>> {
        self.images
            .iter()
            .map(|i| Input {
                image: i,
                offset: i.offset,
                moved: i.vm,
                memory: i.memory(),
                member: i.member.clone(),
            })
            .chain(self.bitcode.iter().map(BitcodeMember::input))
            .collect()
    }

    fn architectures(&self) -> Vec<Architecture> {
        let slices = self
            .slices
            .iter()
            .map(|(at, size, name, (first, last))| Architecture {
                name: name.clone(),
                bytes: (*at, at.saturating_add(*size)),
                memory: self
                    .images
                    .get(*first..*last)
                    .unwrap_or_default()
                    .iter()
                    .map(MachFile::memory)
                    .collect(),
            });
        let bitcode = self.bitcode.iter().map(BitcodeMember::architecture);
        bitcode.chain(slices).collect()
    }
}

impl<'d> MachInput<'d> {
    /// Adds a Mach-O file, or a static library of them, at `offset` in the
    /// input. `own`: whether its addresses are the maps' as they are, if it
    /// is no library. `debug`: a separate debug file.
    fn add_input(
        &mut self,
        data: &'d [u8],
        offset: u64,
        own: bool,
        debug: Option<&'d [u8]>,
    ) -> Result<()> {
        // Image i (counted across the input) at i << 40.
        let moved = |b: &Self| (b.images.len() as u64 + 1) << 40;
        if !Archive::is_archive(data) {
            let m = MachO::parse(data)?;
            let vm = if own { 0 } else { moved(self) };
            let debug = debug.and_then(|d| debug_image(d, &m, m.uuid()));
            self.images.push(MachFile {
                m,
                offset,
                vm,
                member: None,
                debug,
            });
            return Ok(());
        }
        let ar = Archive::parse(data)?;
        self.archive.push((offset, 8, AR_HEADERS));
        for m in ar.members() {
            let start = offset + m.header_offset;
            let data_at = offset + m.data_offset;
            let size = m.data.len() as u64;
            let end = data_at + size;
            self.archive.push((start, data_at - start, AR_HEADERS));
            self.archive
                .push((end, (offset + m.end()).saturating_sub(end), AR_HEADERS));
            match m.kind {
                MemberKind::SymbolTable | MemberKind::EcSymbolTable | MemberKind::XfgHashMap => {
                    self.archive.push((data_at, size, AR_SYMBOLS));
                }
                MemberKind::LongNames => self.archive.push((data_at, size, AR_HEADERS)),
                MemberKind::File => match MachO::parse(m.data) {
                    Ok(macho) => {
                        let vm = moved(self);
                        self.images.push(MachFile {
                            m: macho,
                            offset: data_at,
                            vm,
                            member: Some(String::from_utf8_lossy(&m.name).into_owned()),
                            debug: None,
                        });
                    }
                    Err(_) => match BitcodeMember::new(m.data, data_at, &m.name) {
                        Some(b) => self.bitcode.push(b),
                        None => self.archive.push((data_at, size, AR_NON_MACHO)),
                    },
                },
            }
        }
        Ok(())
    }
}

/// Where a linked image's first section is ([`DwarfInput::first_section`]).
fn first_section(m: &MachO<'_>) -> u64 {
    if m.header().filetype == turbonop_macho::FileType::OBJECT {
        return 0;
    }
    let placed = m.sections().iter().filter(|s| s.segname != b"__DWARF");
    placed.map(|s| s.addr).min().unwrap_or(0)
}

/// The image of a debug file (thin or universal) that goes with `m`: by
/// UUID when both have one, else by architecture.
fn debug_image<'d>(debug: &'d [u8], m: &MachO<'_>, uuid: Option<[u8; 16]>) -> Option<MachO<'d>> {
    let candidates: Vec<MachO<'d>> = match fat_archs(debug) {
        Some(archs) => archs
            .iter()
            .filter_map(|a| {
                debug.get(
                    usize::try_from(a.offset).ok()?
                        ..usize::try_from(a.offset + a.size).ok()?.min(debug.len()),
                )
            })
            .filter_map(|d| MachO::parse(d).ok())
            .collect(),
        None => MachO::parse(debug).ok().into_iter().collect(),
    };
    let same_arch = |c: &MachO<'_>| c.header().cputype == m.header().cputype;
    match uuid {
        Some(u) => candidates
            .into_iter()
            .find(|c| c.uuid().is_none_or(|cu| cu == u) && same_arch(c)),
        None => candidates.into_iter().find(same_arch),
    }
}

/// Whether a symbol is one to charge: not STABS, and at a nonzero address
/// or defined in a section (an object's first function is at 0).
fn is_defined(s: &turbonop_macho::Nlist<'_>) -> bool {
    !s.is_stab() && (s.n_value != 0 || s.is_section_defined())
}

/// Whether it is a linked image whose symbol table has been stripped: no
/// local symbols, nor the debugger's (what is left is what it exports).
fn stripped(m: &MachO<'_>) -> bool {
    use turbonop_macho::FileType;
    !matches!(m.header().filetype, FileType::OBJECT | FileType::DSYM)
        && !m
            .symbols()
            .iter()
            .any(|s| s.is_stab() || (is_defined(s) && s.n_type & turbonop_macho::nlist::N_EXT == 0))
}

/// Each defined symbol (see [`is_defined`]) and where it ends: at
/// the next symbol's address or its section's end, whichever is first.
/// Symbols outside every section are left out.
fn extents<'d>(m: &MachO<'d>) -> Vec<(turbonop_macho::Nlist<'d>, u64)> {
    let sections = m.sections();
    let syms: Vec<_> = m.symbols().into_iter().filter(is_defined).collect();
    let mut starts: Vec<u64> = syms.iter().map(|s| s.n_value).collect();
    starts.sort_unstable();
    starts.dedup();
    let mut out = Vec::new();
    for s in syms {
        let Some(sec) = sections
            .iter()
            .find(|x| s.n_value >= x.addr && s.n_value - x.addr < x.size)
        else {
            continue;
        };
        let next = starts.partition_point(|&a| a <= s.n_value);
        let end = starts
            .get(next)
            .map_or(sec.addr.saturating_add(sec.size), |&n| {
                n.min(sec.addr.saturating_add(sec.size))
            });
        out.push((s, end));
    }
    // Where symbols share an address, the first claims it: let that be a
    // real name, not an assembler-private label (`ltmp0`, `l_.str`; C
    // names start with `_`). Symbols at different addresses never overlap,
    // so only ties are affected.
    out.sort_by_key(|(s, _)| matches!(s.name.first(), Some(b'l' | b'L')));
    out
}

/// Whether `name` is a label LLVM's assembler puts at a section's start:
/// `ltmp` and a number.
fn is_section_label(name: &[u8]) -> bool {
    name.strip_prefix(b"ltmp")
        .is_some_and(|n| !n.is_empty() && n.iter().all(u8::is_ascii_digit))
}

/// `__TEXT,__text`: the section's segment and name. An object's sections
/// share one unnamed segment, so their own segment names are used.
fn section_label(segment: &[u8], s: &turbonop_macho::Section<'_>) -> String {
    let seg = if segment.is_empty() {
        s.segname
    } else {
        segment
    };
    format!(
        "{},{}",
        String::from_utf8_lossy(seg),
        String::from_utf8_lossy(s.sectname)
    )
}

/// bloaty's `--disassemble`: the function `name` (as the symbol table has
/// it, without its leading `_`, or demangled), in a thin file or the first
/// image of a universal one, and the names of the image's addresses.
pub fn function<'d>(
    data: &'d [u8],
    name: &str,
) -> std::result::Result<turbonop_listing::disasm::Function<'d>, String> {
    use turbonop_listing::disasm::Arch;
    let image = match fat_archs(data) {
        Some(archs) => archs
            .iter()
            .find_map(|a| {
                let s = usize::try_from(a.offset).ok()?;
                let n = usize::try_from(a.size).ok()?;
                MachO::parse(data.get(s..s.checked_add(n)?)?).ok()
            })
            .ok_or("no image in the universal file")?,
        None if Archive::is_archive(data) => {
            return Err("give one of the archive's objects to disassemble".into());
        }
        None => MachO::parse(data).map_err(|e| e.to_string())?,
    };
    let isa: Arch = image.header().cputype.arch();
    if !turbonop_isa_code::decodes(isa) {
        return Err(format!(
            "no disassembler for CPU type {:#x}",
            image.header().cputype.0
        ));
    }
    let sections = image.sections();
    let mut demangler = Demangler::new();
    let mut names = Vec::new();
    let mut found = None;
    let mut alone = turbonop_program_model::lookup::Lookup::new(name);
    let asked = crate::stripped::address(name);
    let mut full = String::new();
    for (s, end) in extents(&image) {
        let raw = String::from_utf8_lossy(s.name);
        full.clear();
        let shown = if demangler.demangle_symbol_into(&raw, &mut full) {
            full.clone()
        } else {
            raw.clone().into_owned()
        };
        let code = sections.iter().any(|x| {
            s.n_value >= x.addr
                && s.n_value - x.addr < x.size
                && x.flags
                    & (section_flags::S_ATTR_PURE_INSTRUCTIONS
                        | section_flags::S_ATTR_SOME_INSTRUCTIONS)
                    != 0
        });
        if found.is_none() && code {
            if asked == Some(s.n_value)
                || raw.strip_prefix('_') == Some(name)
                || crate::elf::names_symbol(&mut demangler, &raw, name)
            {
                found = Some((s, end, shown.clone()));
            } else {
                alone.offer(s.n_value, &shown, || (s, end, shown.clone()));
            }
        }
        names.push((s.n_value, shown));
    }
    names.sort_by_key(|n| n.0);
    names.dedup_by_key(|n| n.0);
    // (A stripped image's symbols don't say where the next function is.)
    if stripped(&image) {
        return crate::stripped::function(image.data(), name);
    }
    let (s, end, shown) = match found {
        Some(f) => f,
        None => alone.take().map_err(|e| e.describe("function"))?,
    };
    let sec = sections
        .iter()
        .find(|x| s.n_value >= x.addr && s.n_value - x.addr < x.size)
        .ok_or("no section")?;
    let at = u64::from(sec.offset) + (s.n_value - sec.addr);
    let code = usize::try_from(at)
        .ok()
        .zip(usize::try_from(at + (end - s.n_value)).ok())
        .and_then(|(a, b)| image.data().get(a..b))
        .ok_or_else(|| format!("{shown}: outside the file"))?;
    // (N_ARM_THUMB_DEF: a Thumb function.)
    let thumb = isa == turbonop_listing::disasm::Arch::Arm && s.n_desc & 0x0008 != 0;
    Ok(turbonop_listing::disasm::Function {
        name: shown,
        isa,
        thumb,
        data: None,
        address: s.n_value,
        code,
        symbols: names.into_iter().map(|(a, n)| (a, n.into())).collect(),
        riscv_arch: None,
        big_endian: image.header().endian == turbonop_core::Endian::Big,
        mips_flags: 0,
    })
}

/// Builds the maps of a Mach-O or universal file for `sources`.
pub fn maps(data: &[u8], file_name: &str, sources: &[Source]) -> Result<Maps> {
    maps_with_debug(
        data,
        file_name,
        sources,
        None,
        &Crates::default(),
        SliceChoice::default(),
    )
}

/// [`maps`], with the DWARF of a separate debug file (a dSYM's) for
/// `compileunits`. Of a universal file's images, the maps have the one that
/// `slice` chooses at its own addresses, and the others' addresses moved
/// apart (they are often the same).
pub fn maps_with_debug(
    data: &[u8],
    file_name: &str,
    sources: &[Source],
    debug: Option<&[u8]>,
    crates: &Crates,
    slice: SliceChoice,
) -> Result<Maps> {
    let mut input = MachInput::default();
    if let Some(archs) = fat_archs(data) {
        input.fat_header = Some(fat_header_size(data));
        let chosen = fat_slice(data, slice).map(|(a, _)| a.offset);
        for a in archs {
            let (Ok(s), Ok(n)) = (usize::try_from(a.offset), usize::try_from(a.size)) else {
                continue;
            };
            let Some(slice) = data.get(s..s.saturating_add(n).min(data.len())) else {
                continue;
            };
            let name = a.cputype.arch_name(a.cpusubtype);
            let first = input.images.len();
            let own = chosen == Some(a.offset);
            if input.add_input(slice, a.offset, own, debug).is_ok() {
                let images = (first, input.images.len());
                let size = slice.len() as u64;
                input.slices.push((a.offset, size, name, images));
            }
        }
        if input.images.is_empty() && input.archive.is_empty() {
            if turbonop_image::is_universal_bitcode(data) {
                let what = turbonop_image::UNIVERSAL_BITCODE;
                return Err(Error::new(ErrorKind::Unsupported, 0, what));
            }
            return Err(Error::new(ErrorKind::Malformed, 0, "universal file"));
        }
    } else {
        input.add_input(data, 0, true, debug)?;
        let name = input.images.first().map_or_else(
            || String::from("unknown"),
            |i| i.m.header().cputype.arch_name(i.m.header().cpusubtype),
        );
        let images = (0, input.images.len());
        input.slices.push((0, data.len() as u64, name, images));
    }
    let len = data.len() as u64;
    Ok(builder::maps(&input, len, file_name, sources, crates))
}

#[cfg(test)]
#[path = "macho_tests.rs"]
mod tests;
