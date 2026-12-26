//! bloaty's data sources for ELF files: executables, shared objects,
//! relocatable objects, and archives of objects (`.a`).
//!
//! What the sources are is bloaty's (`elf.cc`), but where the last
//! paragraphs say otherwise; what is common to every format is in
//! [`crate::builder`]:
//!
//! - The base map is the `segments` source: each `PT_LOAD` segment as
//!   `LOAD #i [RWX]` (then `PT_TLS` as `TLS`), then the file header,
//!   section header table, and program header table, then `[Unmapped]`.
//!   Objects have no segments, so their sections stand in, named by their
//!   flags (`Section [AX]`), at synthetic addresses: section *i* of the
//!   input's sections (counted across an archive's members) at `i << 40`.
//! - `sections` names each section; `armembers` names the member (the file,
//!   outside an archive) that holds each section and byte.
//! - `symbols` (names demangled short, as abseil does), `fullsymbols`,
//!   and `rawsymbols` charge each sized symbol of `.symtab` its range (symbols
//!   in sections that aren't loaded, by file offset), then charges to the
//!   symbol at the address they describe: symbol table entries and their
//!   names, relocation entries, `.eh_frame` FDEs, `.eh_frame_hdr` table
//!   entries, and LSDAs. First, though, the code of each function (x86-64 and
//!   ARM64) is disassembled for the data it refers to (see
//!   [`turbonop_listing::disasm`]), and data no symbol covers is charged to the first
//!   function that refers to it: a string literal, to the function that
//!   prints it. `compileunits` charges it, and the tables, to the unit of
//!   the referring code, but for data another object may define (see
//!   [`crate::charging`]); `inlines` charges it to the line, and no tables.
//! - Every source but `segments` falls back to `[section x]`, the headers,
//!   `[LOAD #i [RWX]]`, and `[Unmapped]`; `segments` skips the first two.
//!
//! Where bloaty is wrong we are not (tools/bloaty/README.md has the evidence
//! for each kind of difference): unnamed
//! sections are skipped rather than ending the section walk; the first
//! entry of a relocation table is charged like the others; `SHT_REL`
//! tables are charged too, not only `SHT_RELA`; a function's exception table
//! (its LSDA, in `.gcc_except_table`) is its own, as its FDE is; an object's `.eh_frame`,
//! whose pointers are unrelocated, is not read for addresses; integers
//! are read in the file's byte order; referenced data runs to the next
//! referenced address, symbol, or section end, whichever is first (bloaty's
//! "unknown size" runs to whatever range happens to be added next), and
//! only data no symbol has is charged; ARM64 code is searched for
//! references too; objects, whose code is unrelocated, are not; a
//! thread-local variable is charged its initial value (bloaty takes its
//! offset in the storage for an address); and a vtable is the unit's that
//! defines it, not one's that uses it.
//!
//! As bloaty does, a fallback range of at most 16 bytes right after a
//! labeled one is counted as its padding when rolling up, but not where a
//! section starts (see
//! [`crate::rangemap::RangeMap::with_padding_absorbed`]).

use turbonop_archive::{Archive, MemberKind};
use turbonop_core::{Error, ErrorKind, Result};
use turbonop_demangle::itanium::Demangler;
use turbonop_elf::{Elf, Section, Symbol};
use turbonop_elf::{
    FileType, Machine, SectionType, SegmentType, SymbolBinding, SymbolType, SymbolVisibility,
    section_flags, section_index, segment_flags,
};
use turbonop_elf_image::{ImageFile, Segment};

use crate::attached::Attached;
use crate::bitcode_member::{self, BitcodeMember};
use crate::builder::{self, Architecture, At, Entry, Extent, Input, Loaded, Name, Part, Place};
use crate::crates::Crates;
use crate::dwarf_units::DwarfInput;
use crate::sources::{Maps, Source};

pub const ELF_HEADER: &str = "[ELF Header]";
pub const ELF_SECTION_HEADERS: &str = "[ELF Section Headers]";
pub const ELF_PROGRAM_HEADERS: &str = "[ELF Program Headers]";
pub const AR_HEADERS: &str = "[AR Headers]";
pub const AR_SYMBOLS: &str = "[AR Symbol Table]";
pub const AR_NON_ELF: &str = "[AR Non-ELF Member File]";

/// Whether `data` is an ELF file, or an archive whose first member file
/// is one.
pub fn is_elf_input(data: &[u8]) -> bool {
    if Elf::is_elf(data) {
        return true;
    }
    bitcode_member::first_native(data).is_some_and(Elf::is_elf)
}

/// bloaty's `ToVMAddr`: in objects (and archives), section-relative
/// addresses become `(section << 40) | addr`.
fn to_vm(addr: u64, section: u64, object: bool) -> Option<u64> {
    if !object {
        return Some(addr);
    }
    (section < 1 << 24 && addr < 1 << 40).then_some((section << 40) | addr)
}

fn flags_label(flags: u64) -> String {
    let mut s = String::from("Section [");
    for (bit, c) in [
        (section_flags::ALLOC, 'A'),
        (section_flags::WRITE, 'W'),
        (section_flags::EXECINSTR, 'X'),
    ] {
        if flags & bit != 0 {
            s.push(c);
        }
    }
    s.push(']');
    s
}

fn segment_label(index: usize, flags: u32, escaped: bool) -> String {
    let mut s = format!("LOAD #{index} [");
    for (bit, c) in [
        (segment_flags::R, 'R'),
        (segment_flags::W, 'W'),
        (segment_flags::X, 'X'),
    ] {
        if flags & bit != 0 {
            s.push(c);
        }
    }
    s.push(']');
    if escaped { format!("[{s}]") } else { s }
}

/// Where a symbol of `elf` (a unit's, or its debug file's) is. A thread-local
/// variable's value is not an address but an offset in the thread-local
/// storage: it is where its initial value is, in `storage` (the unit's:
/// address and size in the file), if it has one there (each thread's copy,
/// and what starts as zeros, are no part of the image).
fn symbol_address(sym: &Symbol<'_>, storage: Option<(u64, u64)>) -> Option<u64> {
    if sym.kind != SymbolType::TLS {
        return Some(sym.value);
    }
    let (start, size) = storage?;
    if sym.value >= size {
        return None;
    }
    start.checked_add(sym.value)
}

/// The largest MiniDebugInfo (`.gnu_debugdata`) read: a symbol table.
const MAX_MINI_DEBUG: u64 = 1 << 28;

/// An ELF image's MiniDebugInfo: the ELF file (a symbol table) its
/// `.gnu_debugdata` section holds, xz-compressed, decompressed.
pub fn mini_debug_info(data: &[u8]) -> Option<Vec<u8>> {
    let elf = Elf::parse(data).ok()?;
    let sec = elf
        .sections()
        .iter()
        .find(|s| s.name == b".gnu_debugdata")?;
    turbonop_debuginfo::decompress::xz(elf.section_data(sec), MAX_MINI_DEBUG)
}

/// One ELF file of the input: the whole input, or an archive member.
struct ElfFile<'d> {
    /// It as an image (its segments read), or, if it is an object, its ELF.
    file: core::result::Result<ImageFile<'d>, Elf<'d>>,
    /// Where it starts in the input.
    offset: u64,
    /// Its name, if it is an archive's member.
    member: Option<String>,
    /// Whether its sections' addresses are made up (see [`to_vm`]).
    object: bool,
    /// The number of sections of the files before it, for those.
    index_base: u64,
    /// Its separate debug file, or its MiniDebugInfo.
    debug: Option<Elf<'d>>,
}

impl<'d> ElfFile<'d> {
    /// What it shares with every ELF file.
    fn elf(&self) -> &Elf<'d> {
        match &self.file {
            Ok(image) => image.elf(),
            Err(object) => object,
        }
    }

    fn segments(&self, kind: SegmentType) -> impl Iterator<Item = &Segment> {
        let segments = self.file.as_ref().map_or(&[][..], ImageFile::segments);
        segments.iter().filter(move |p| p.kind == kind)
    }

    /// `[offset, offset + size)` of its data, clamped to it, in the input.
    fn file_range(&self, offset: u64, size: u64) -> (u64, u64) {
        let len = self.elf().data().len() as u64;
        let start = offset.min(len);
        let end = start + size.min(len - start);
        (self.offset + start, self.offset + end)
    }

    /// Where an image's thread-local variables' initial values are: their
    /// address and size in the file.
    fn thread_storage(&self) -> Option<(u64, u64)> {
        let storage = self.segments(SegmentType::TLS).next()?;
        Some((storage.vaddr, storage.filesz))
    }

    /// Where one of its symbols (or its debug file's) is in memory (see
    /// [`symbol_address`]).
    fn address(&self, sym: &Symbol<'_>) -> Option<u64> {
        if self.object {
            return to_vm(sym.value, self.index_base + u64::from(sym.shndx), true);
        }
        let thread_local = sym.kind == SymbolType::TLS;
        let storage = thread_local.then(|| self.thread_storage()).flatten();
        symbol_address(sym, storage)
    }

    /// What the symbol table of `elf` names: its own, or its debug file.
    fn symbols_of(&self, elf: &Elf<'d>, own: bool) -> Vec<builder::Symbol<'d>> {
        let sections = elf.sections();
        let mut out = Vec::new();
        for table in sections.iter().filter(|s| s.kind == SectionType::SYMTAB) {
            for sym in elf.symbols_in(table).iter().skip(1) {
                if matches!(sym.kind, SymbolType::SECTION | SymbolType::FILE)
                    || sym.shndx == section_index::UNDEF
                {
                    continue;
                }
                let section = (sym.shndx < section_index::LORESERVE)
                    .then(|| sections.get(sym.shndx as usize))
                    .flatten();
                let place = match section {
                    // Not loaded: by file offset (a debug file's aren't in
                    // the input).
                    Some(s) if !s.is_alloc() => {
                        if !own {
                            continue;
                        }
                        let at = s.offset.wrapping_add(sym.value.wrapping_sub(s.addr));
                        Place::File(at, at.saturating_add(sym.size))
                    }
                    _ => {
                        let Some(at) = self.address(sym) else {
                            continue;
                        };
                        Place::Memory(at, at.saturating_add(sym.size))
                    }
                };
                out.push(builder::Symbol {
                    name: if sym.name.is_empty() {
                        Name::Shown(format!("[Anonymous symbol #{}]", sym.index).into())
                    } else {
                        Name::Raw(sym.name.into())
                    },
                    place,
                    address: match place {
                        Place::Memory(at, _) if !self.object => Some(at),
                        _ => None,
                    },
                    is_function: sym.kind == SymbolType::FUNC
                        && sym.size > 0
                        && section.is_some_and(Section::is_alloc),
                    // (The linker makes a hidden symbol local, but it was
                    // one every object could refer to.)
                    strong: match sym.bind {
                        SymbolBinding::GLOBAL => true,
                        SymbolBinding::LOCAL => sym.visibility != SymbolVisibility::DEFAULT,
                        _ => false,
                    },
                });
            }
        }
        out
    }
}

impl<'d> builder::Image<'d> for ElfFile<'d> {
    fn data(&self) -> &'d [u8] {
        self.elf().data()
    }

    fn is_wide(&self) -> bool {
        self.elf().class() == turbonop_elf::Class::Elf64
    }

    fn is_relocated(&self) -> bool {
        !self.object
    }

    fn symbols(&self) -> Vec<builder::Symbol<'d>> {
        self.symbols_of(self.elf(), true)
    }

    fn is_stripped(&self) -> bool {
        let sections = self.elf().sections();
        !self.object && !sections.iter().any(|s| s.kind == SectionType::SYMTAB)
    }

    fn debug_symbols(&self) -> Option<Vec<builder::Symbol<'d>>> {
        self.debug.as_ref().map(|d| self.symbols_of(d, false))
    }

    fn loaded(&self) -> Vec<Loaded> {
        let sections = self.elf().sections().iter();
        sections
            .filter(|s| s.is_alloc() && !is_table(s))
            // (`.tbss` has no memory of its own: only its threads do.)
            .filter(|s| {
                s.kind != SectionType::NOBITS || s.flags & turbonop_elf::section_flags::TLS == 0
            })
            .map(|s| Loaded {
                start: s.addr,
                end: s.addr.saturating_add(s.size),
                is_pointers: s.name.starts_with(b".got"),
            })
            .collect()
    }

    fn bytes(&self, start: u64, end: u64) -> Option<&'d [u8]> {
        let elf = self.elf();
        let section = elf.sections().iter().find(|s| {
            s.is_alloc()
                && s.kind != SectionType::NOBITS
                && start.checked_sub(s.addr).is_some_and(|at| at < s.size)
        })?;
        let data = elf.section_data(section);
        let at = usize::try_from(start - section.addr).ok()?;
        let size = usize::try_from(end.checked_sub(start)?).unwrap_or(usize::MAX);
        let data = data.get(at..)?;
        Some(&data[..data.len().min(size)])
    }

    /// bloaty's `ReadELFTables`.
    fn entries(&self, add: &mut dyn FnMut(Entry)) {
        // (First: a relocation goes to whoever has what it patches, an FDE's
        // function say.)
        if !self.object {
            builder::descriptions(self.data(), add);
        }
        let elf = self.elf();
        let sections = elf.sections();
        for s in sections {
            match s.kind {
                SectionType::SYMTAB | SectionType::DYNSYM => {
                    let entry = if self.is_wide() { 24 } else { 16 };
                    let stride = if s.entsize == 0 { entry } else { s.entsize };
                    let strings = sections
                        .get(s.link as usize)
                        .filter(|t| t.kind == SectionType::STRTAB);
                    for sym in elf.symbols_in(s).iter().skip(1) {
                        if sym.kind == SymbolType::SECTION || sym.shndx == section_index::UNDEF {
                            continue;
                        }
                        let Some(of) = self.address(sym) else {
                            continue;
                        };
                        if !sym.name.is_empty()
                            && let Some(t) = strings
                        {
                            // The name, and its terminator.
                            let name_at = t.offset.saturating_add(u64::from(sym.name_offset));
                            add(Entry::new(
                                At::Memory(of),
                                name_at,
                                sym.name.len() as u64 + 1,
                            ));
                        }
                        let at = s.offset + sym.index as u64 * stride;
                        add(Entry::new(At::Memory(of), at, stride));
                    }
                }
                SectionType::RELA | SectionType::REL => {
                    for r in elf.relocations_in(s) {
                        let section = self.index_base + u64::from(s.info);
                        if let Some(of) = to_vm(r.offset, section, self.object) {
                            add(Entry::new(At::Memory(of), r.file_offset, r.size));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn dwarf(&self, offset: u64, moved: u64) -> Vec<DwarfInput<'_>> {
        // (A debug file's bytes are not the input's to charge.)
        let debug = self.debug.iter().map(|d| (d, None));
        debug
            .chain([(self.elf(), Some(offset))])
            .map(|(elf, in_input)| DwarfInput {
                endian: elf.endian(),
                sections: turbonop_debuginfo::decompress::elf_dwarf_sections(elf, in_input),
                code_at: None,
                moved,
                first_section: first_section(elf),
                thread_storage: self.thread_storage().map(|s| s.0),
                data_at: Vec::new(),
                elf: Some(elf).filter(|e| e.header().kind != FileType::Relocatable),
            })
            .collect()
    }
}

/// An ELF file, or an archive of them.
struct ElfInput<'d> {
    files: Vec<ElfFile<'d>>,
    /// The bitcode among its members.
    bitcode: Vec<BitcodeMember<'d>>,
    /// The archive's own structures: (offset, size, name).
    archive: Vec<(u64, u64, &'static str)>,
    /// Whether it is objects': their sections stand in for segments.
    object: bool,
}

impl ElfInput<'_> {
    /// Each section, as `name` names it (none it doesn't).
    fn sections(&self, name: impl Fn(&Section<'_>) -> String, add: &mut dyn FnMut(&str, Extent)) {
        for f in &self.files {
            for s in f.elf().sections().iter().skip(1) {
                if s.name.is_empty() {
                    continue;
                }
                let Some(at) = to_vm(s.addr, f.index_base + s.index as u64, self.object) else {
                    continue;
                };
                let size = if s.is_alloc() { s.size } else { 0 };
                let bytes = f.file_range(s.offset, s.file_size());
                add(&name(s), (Some((at, size)), bytes));
            }
        }
    }

    fn segments(&self, escaped: bool, add: &mut dyn FnMut(&str, Extent)) {
        for kind in [SegmentType::LOAD, SegmentType::TLS] {
            for f in &self.files {
                for p in f.segments(kind) {
                    let name = if kind == SegmentType::TLS {
                        String::from("TLS")
                    } else {
                        segment_label(p.index, p.flags, escaped)
                    };
                    let bytes = f.file_range(p.offset, p.filesz);
                    add(&name, (Some((p.vaddr, p.memsz)), bytes));
                }
            }
        }
    }

    fn headers(&self, add: &mut dyn FnMut(&str, Extent)) {
        for f in &self.files {
            for ((at, size), name) in [
                (f.elf().header_range(), ELF_HEADER),
                (f.elf().section_headers_range(), ELF_SECTION_HEADERS),
                (f.elf().program_headers_range(), ELF_PROGRAM_HEADERS),
            ] {
                add(name, (None, f.file_range(at, size)));
            }
        }
    }
}

impl<'d> builder::Format<'d> for ElfInput<'d> {
    fn parts(&self, part: Part, add: &mut dyn FnMut(&str, Extent)) {
        self.bitcode.iter().for_each(|b| b.parts(part, add));
        match part {
            Part::Archive => {
                for &(at, size, name) in &self.archive {
                    add(name, (None, (at, at.saturating_add(size))));
                }
            }
            Part::Segments if self.object => self.sections(|s| flags_label(s.flags), add),
            Part::Segments => self.segments(false, add),
            Part::Unsegmented => self.headers(add),
            Part::Sections => {
                self.sections(|s| String::from_utf8_lossy(s.name).into_owned(), add);
            }
            Part::Headers => {}
            Part::Fallback => {
                self.sections(
                    |s| format!("[section {}]", String::from_utf8_lossy(s.name)),
                    add,
                );
                self.headers(add);
                self.segments(true, add);
            }
        }
    }

    fn attached(&self) -> Option<Attached> {
        let [file] = self.files.as_slice() else {
            return None;
        };
        let sections = file.elf().sections().iter();
        let data = sections.filter(|s| s.name == b".data");
        let places = data.map(|s| s.offset..s.offset.saturating_add(s.size));
        Attached::find(file.elf().data(), places)
    }

    fn inputs(&self) -> Vec<Input<'_, 'd>> {
        let whole = (0, u64::MAX);
        self.files
            .iter()
            .map(|f| Input {
                image: f,
                offset: f.offset,
                moved: 0,
                memory: if self.object {
                    let end = f.index_base + f.elf().sections().len() as u64;
                    let start = to_vm(0, f.index_base, true).unwrap_or(u64::MAX);
                    (start, to_vm(0, end, true).unwrap_or(u64::MAX))
                } else {
                    whole
                },
                member: f.member.clone(),
            })
            .chain(self.bitcode.iter().map(BitcodeMember::input))
            .collect()
    }

    fn architectures(&self) -> Vec<Architecture> {
        let whole = (0, u64::MAX);
        let name = self.files.first().map_or_else(
            || String::from("unknown"),
            |f| machine_name(f.elf().header().machine),
        );
        let native = Architecture {
            name,
            bytes: whole,
            memory: vec![whole],
        };
        let bitcode = self.bitcode.iter().map(BitcodeMember::architecture);
        bitcode.chain([native]).collect()
    }
}

/// Whether `s` is a table for the loader or the unwinder, each of whose
/// entries is some symbol's (see `tables_into`) or no one's: not data of
/// whoever takes its address (the C runtime registers all of `.eh_frame`;
/// a static executable relocates itself from `.rela.dyn`).
fn is_table(s: &Section<'_>) -> bool {
    !matches!(s.kind, SectionType::PROGBITS | SectionType::NOBITS)
        || matches!(s.name, b".eh_frame" | b".eh_frame_hdr")
}

/// Where a linked file's first section in memory is
/// ([`crate::dwarf_units::DwarfInput::first_section`]).
fn first_section(elf: &Elf<'_>) -> u64 {
    if elf.header().kind == FileType::Relocatable {
        return 0;
    }
    let placed = elf.sections().iter().filter(|s| s.is_alloc());
    placed.map(|s| s.addr).min().unwrap_or(0)
}

/// The architecture an ELF machine number names.
fn machine_name(machine: Machine) -> String {
    match machine {
        Machine::X86_64 => "x86_64".into(),
        Machine::I386 => "i386".into(),
        Machine::AARCH64 => "aarch64".into(),
        Machine::ARM => "arm".into(),
        Machine::RISCV => "riscv".into(),
        Machine::LOONGARCH => "loongarch".into(),
        Machine::MIPS => "mips".into(),
        Machine::PPC => "powerpc".into(),
        Machine::PPC64 => "powerpc64".into(),
        m => format!("machine_{}", m.0),
    }
}

/// Whether `name` (as given on the command line) names the symbol `raw`:
/// as the symbol table has it, or demangled, short or in full.
pub(crate) fn names_symbol(demangler: &mut Demangler, raw: &str, name: &str) -> bool {
    let mut buf = String::new();
    raw == name || (demangler.demangle_short_into(raw, &mut buf) && buf == name) || {
        buf.clear();
        demangler.demangle_symbol_into(raw, &mut buf) && buf == name
    }
}

/// bloaty's `--disassemble`: the function `name` (see `names_symbol`),
/// and the names of the file's addresses.
pub fn function<'d>(
    data: &'d [u8],
    name: &str,
) -> std::result::Result<turbonop_listing::disasm::Function<'d>, String> {
    use turbonop_listing::disasm::Arch;
    if Archive::is_archive(data) {
        return Err("give one of the archive's objects to disassemble".into());
    }
    let elf = Elf::parse(data).map_err(|e| e.to_string())?;
    let isa: Arch = elf.header().machine.arch(elf.class());
    // (Big-endian ARM code is little-endian only when linked BE8.)
    const EF_ARM_BE8: u32 = 0x0080_0000;
    let be32 = isa == Arch::Arm
        && elf.endian() == turbonop_core::Endian::Big
        && elf.header().flags & EF_ARM_BE8 == 0;
    if !turbonop_isa_code::decodes(isa) || be32 {
        return Err(format!(
            "no disassembler for {}{}",
            machine_name(elf.header().machine),
            if be32 { " (big-endian BE32 code)" } else { "" }
        ));
    }
    let sections = elf.sections();
    let mut demangler = Demangler::new();
    let mut names: Vec<(u64, String)> = Vec::new();
    let mut data_marks: Vec<u64> = Vec::new();
    let mut found = None;
    let mut alone = turbonop_program_model::lookup::Lookup::new(name);
    let asked = crate::stripped::address(name);
    let mut full = String::new();
    for table in sections
        .iter()
        .filter(|s| s.kind == SectionType::SYMTAB || s.kind == SectionType::DYNSYM)
    {
        for sym in elf.symbols_in(table).iter().skip(1) {
            if sym.name.is_empty()
                || sym.shndx == section_index::UNDEF
                || matches!(sym.kind, SymbolType::SECTION | SymbolType::FILE)
            {
                continue;
            }
            // (ARM's mapping symbols mark code and data: `$d` starts data.)
            if isa == turbonop_listing::disasm::Arch::Arm && is_mapping_symbol(sym.name) {
                if sym.name.starts_with(b"$d") {
                    data_marks.push(sym.value);
                }
                continue;
            }
            let raw = String::from_utf8_lossy(sym.name);
            full.clear();
            let shown = if demangler.demangle_symbol_into(&raw, &mut full) {
                full.clone()
            } else {
                raw.clone().into_owned()
            };
            if found.is_none() && sym.kind == SymbolType::FUNC && sym.size > 0 {
                // (A Thumb function's symbol is at an odd address.)
                let start = sym.value & !u64::from(isa == Arch::Arm);
                if asked == Some(start) || names_symbol(&mut demangler, &raw, name) {
                    found = Some((*sym, shown.clone()));
                } else {
                    alone.offer(sym.value, &shown, || (*sym, shown.clone()));
                }
            }
            // (Thumb functions' symbols are at odd addresses.)
            let at = if isa == turbonop_listing::disasm::Arch::Arm && sym.kind == SymbolType::FUNC {
                sym.value & !1
            } else {
                sym.value
            };
            names.push((at, shown));
        }
    }
    names.sort_by_key(|n| n.0);
    names.dedup_by_key(|n| n.0);
    let (sym, shown) = match found {
        Some(f) => f,
        None => match alone.take() {
            Ok(f) => f,
            Err(e) if e.count == 0 => return crate::stripped::function(data, name),
            Err(e) => return Err(e.describe("function")),
        },
    };
    let sec = sections
        .get(sym.shndx as usize)
        .filter(|s| s.kind != SectionType::NOBITS && sym.value >= s.addr)
        .ok_or_else(|| format!("{shown}: not in a section with contents"))?;
    let data = elf.section_data(sec);
    let start = usize::try_from(
        (sym.value & !u64::from(isa == turbonop_listing::disasm::Arch::Arm)) - sec.addr,
    )
    .unwrap_or(usize::MAX);
    let code = data
        .get(start..)
        .map(|c| &c[..c.len().min(usize::try_from(sym.size).unwrap_or(usize::MAX))])
        .ok_or_else(|| format!("{shown}: outside its section"))?;
    // (An ARM function's literal pool: data, from its `$d`.)
    let begin = sym.value & !1;
    let data_from = data_marks
        .iter()
        .copied()
        .filter(|&d| d > begin && d - begin < code.len() as u64)
        .min();
    // (A 32-bit ARM function at an odd address is Thumb code, at the
    // even one.)
    let thumb = isa == turbonop_listing::disasm::Arch::Arm && sym.value & 1 == 1;
    Ok(turbonop_listing::disasm::Function {
        name: shown,
        isa,
        thumb,
        data: data_from,
        address: sym.value & !u64::from(thumb),
        code,
        symbols: names.into_iter().map(|(a, n)| (a, n.into())).collect(),
        riscv_arch: elf.riscv_arch().map(str::to_string),
        big_endian: elf.endian() == turbonop_core::Endian::Big,
        mips_flags: if elf.header().machine == Machine::MIPS {
            elf.header().flags
        } else {
            0
        },
    })
}

/// Whether an ELF symbol is one of ARM's mapping symbols (`$a`, `$t`,
/// `$d`, perhaps with `.something` after).
pub(crate) fn is_mapping_symbol(name: &[u8]) -> bool {
    matches!(
        name,
        [b'$', b'a' | b't' | b'd' | b'x'] | [b'$', b'a' | b't' | b'd' | b'x', b'.', ..]
    )
}

/// Builds the maps of an ELF file, or an archive of them, for `sources`.
pub fn maps(data: &[u8], file_name: &str, sources: &[Source]) -> Result<Maps> {
    maps_with_debug(data, file_name, sources, None, &Crates::default())
}

/// [`maps`], with a separate debug file (an ELF file with the DWARF a
/// stripped image lacks) for `compileunits`, and the image's crates for
/// `crates`.
pub fn maps_with_debug(
    data: &[u8],
    file_name: &str,
    sources: &[Source],
    debug: Option<&[u8]>,
    crates: &Crates,
) -> Result<Maps> {
    // Without a debug file, the image's MiniDebugInfo, if it has one.
    let mini = if debug.is_none() {
        mini_debug_info(data)
    } else {
        None
    };
    let debug = debug.or(mini.as_deref());
    let debug = debug.map(Elf::parse).transpose()?;
    // A debug file for another build would misattribute everything.
    if let Some(d) = &debug
        && let Ok(main) = Elf::parse(data)
        && let (Some(a), Some(b)) = (main.build_id(), d.build_id())
        && a != b
    {
        return Err(Error::new(
            ErrorKind::Malformed,
            0,
            "debug file build ID (it is for another build)",
        ));
    }
    let mut files = Vec::new();
    let mut bitcode = Vec::new();
    let mut archive = Vec::new();
    let object;
    if Archive::is_archive(data) {
        object = true;
        let ar = Archive::parse(data)?;
        let mut index_base = 0u64;
        archive.push((0, 8, AR_HEADERS));
        for m in ar.members() {
            let end = m.data_offset + m.data.len() as u64;
            archive.push((m.header_offset, m.data_offset - m.header_offset, AR_HEADERS));
            archive.push((end, m.end().saturating_sub(end), AR_HEADERS));
            match m.kind {
                MemberKind::SymbolTable | MemberKind::EcSymbolTable | MemberKind::XfgHashMap => {
                    archive.push((m.data_offset, m.data.len() as u64, AR_SYMBOLS));
                }
                MemberKind::LongNames => {
                    archive.push((m.data_offset, m.data.len() as u64, AR_HEADERS));
                }
                MemberKind::File => match Elf::parse(m.data) {
                    Ok(elf) => {
                        let sections = elf.sections().len() as u64;
                        files.push(ElfFile {
                            file: ImageFile::from_elf(elf),
                            offset: m.data_offset,
                            member: Some(String::from_utf8_lossy(&m.name).into_owned()),
                            object,
                            index_base,
                            debug: None,
                        });
                        index_base += sections;
                    }
                    Err(_) => match BitcodeMember::new(m.data, m.data_offset, &m.name) {
                        Some(b) => bitcode.push(b),
                        None => archive.push((m.data_offset, m.data.len() as u64, AR_NON_ELF)),
                    },
                },
            }
        }
    } else {
        let elf = Elf::parse(data)?;
        object = elf.header().kind == FileType::Relocatable;
        files.push(ElfFile {
            file: ImageFile::from_elf(elf),
            offset: 0,
            member: None,
            object,
            index_base: 0,
            debug: debug.filter(|_| !object),
        });
    }
    if files.is_empty() && archive.is_empty() {
        return Err(Error::new(ErrorKind::Malformed, 0, "ELF input"));
    }
    let input = ElfInput {
        files,
        bitcode,
        archive,
        object,
    };
    let len = data.len() as u64;
    Ok(builder::maps(&input, len, file_name, sources, crates))
}

#[cfg(test)]
mod rust_statics_tests {
    use super::*;

    /// The statics of units built with line tables only are their units',
    /// where the symbol table proves it.
    #[test]
    fn statics_of_units_with_line_tables_only() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../testdata/rust/statics-x86_64-linux"
        );
        let data = std::fs::read(path).unwrap();
        let maps = maps(&data, "statics", &[Source::CompileUnits]).unwrap();
        let elf = Elf::parse(&data).unwrap();
        for (name, unit) in [
            ("6PRICES", Some("prices.rs")),
            ("5RATES", Some("prices.rs")),
            ("6HIDDEN", Some("prices.rs")),
            ("4MAIN", Some("statics.rs")),
            ("3OWN", Some("stock.rs")),
            // (Of a crate of several units.)
            ("6COUNTS", None),
            ("7SHELVES", None),
        ] {
            let symbols = elf.symbols();
            let s = (symbols.iter())
                .find(|s| s.name.ends_with(name.as_bytes()))
                .unwrap();
            let of = maps.sources[0].1.vm.get(s.value).unwrap();
            let label = maps.labels.name(of.label);
            match unit {
                Some(unit) => assert!(label.contains(unit), "{name}: {label}"),
                None => assert!(!label.contains(".rs"), "{name}: {label}"),
            }
        }
    }
}

#[cfg(test)]
#[path = "elf_tests.rs"]
mod tests;
