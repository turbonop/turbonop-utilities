//! bloaty's data sources for ELF files: executables, shared objects,
//! relocatable objects, and archives of objects (`.a`).
//!
//! This follows bloaty's `elf.cc`:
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
//!   names, relocation entries, `.eh_frame` FDEs, and `.eh_frame_hdr`
//!   table entries. First, though, the code of each function (x86-64 and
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
//! tables are charged too, not only `SHT_RELA`; an object's `.eh_frame`,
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
use turbonop_elf_image::ImageFile;

use crate::charging::{LeaveOut, Named};
use crate::crates::Crates;
use crate::rangemap::{DualMap, Label, Labels, Starts};
use crate::sources::{Maps, Source, UNMAPPED};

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
    Archive::is_archive(data)
        && Archive::parse(data)
            .ok()
            .and_then(|ar| ar.files().next())
            .is_some_and(|m| Elf::is_elf(m.data))
}

/// One ELF file of the input: the whole input, or an archive member.
struct Unit<'d> {
    /// It as an image (its segments read), or, if it is an object, its ELF.
    file: core::result::Result<ImageFile<'d>, Elf<'d>>,
    /// Where its data starts in the input.
    offset: u64,
    /// Its member name (the input's name outside an archive).
    name: String,
    /// The number of sections of the units before it, for synthetic
    /// object addresses.
    index_base: u64,
}

impl<'d> Unit<'d> {
    /// What it shares with every ELF file.
    fn elf(&self) -> &Elf<'d> {
        match &self.file {
            Ok(image) => image.elf(),
            Err(object) => object,
        }
    }

    /// What it has as an image (its segments), unless it is an object.
    fn image(&self) -> Option<&ImageFile<'d>> {
        self.file.as_ref().ok()
    }

    /// `[offset, offset + size)` of the unit's data, clamped to it, as
    /// input file offsets.
    fn file_range(&self, offset: u64, size: u64) -> (u64, u64) {
        let len = self.elf().data().len() as u64;
        let start = offset.min(len);
        let end = start + size.min(len - start);
        (self.offset + start, self.offset + end)
    }

    /// Where an image's thread-local variables' initial values are: their
    /// address and size in the file.
    fn thread_storage(&self) -> Option<(u64, u64)> {
        let segments = self.image()?.segments();
        let storage = segments.iter().find(|p| p.kind == SegmentType::TLS)?;
        Some((storage.vaddr, storage.filesz))
    }

    /// Where one of its symbols is in the maps (see [`symbol_address`]).
    fn symbol_vm(&self, sym: &Symbol<'_>, object: bool) -> Option<u64> {
        if object {
            return to_vm(sym.value, self.index_base + u64::from(sym.shndx), true);
        }
        let thread_local = sym.kind == SymbolType::TLS;
        let storage = thread_local.then(|| self.thread_storage()).flatten();
        symbol_address(sym, storage)
    }

    /// A section's file extent (none for `SHT_NOBITS`), clamped.
    fn section_file(&self, s: &Section<'_>) -> (u64, u64) {
        self.file_range(s.offset, s.file_size())
    }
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

/// How `sections_into` names sections.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SectionsBy {
    Name,
    Escaped,
    Flags,
    Member,
}

/// A symbol's name as `source` shows it (demangled or not).
fn symbol_name(
    sym: &Symbol<'_>,
    source: Source,
    crates: &Crates,
    address: Option<u64>,
    demangler: &mut Demangler,
    buf: &mut String,
) -> String {
    if sym.name.is_empty() {
        return format!("[Anonymous symbol #{}]", sym.index);
    }
    shown_name(sym.name, source, crates, address, demangler, buf)
}

/// The name of what is at `address` (if that is known) as `source` shows
/// it: demangled or not, or its crate.
pub(crate) fn shown_name(
    raw: &[u8],
    source: Source,
    crates: &Crates,
    address: Option<u64>,
    demangler: &mut Demangler,
    buf: &mut String,
) -> String {
    let raw = String::from_utf8_lossy(raw);
    buf.clear();
    let ok = match source {
        Source::Symbols => demangler.demangle_short_into(&raw, buf),
        Source::FullSymbols | Source::Crates | Source::CrateOrigins => {
            demangler.demangle_symbol_into(&raw, buf)
        }
        _ => false,
    };
    let name: &str = if ok { buf } else { &raw };
    source
        .is_crates()
        .then(|| crates.label(source, name, Some(&raw), address))
        .flatten()
        .unwrap_or_else(|| name.to_string())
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

struct Builder<'d> {
    data: &'d [u8],
    units: Vec<Unit<'d>>,
    /// The archive's own structures: (offset, size, label name).
    ar_ranges: Vec<(u64, u64, &'static str)>,
    object: bool,
    labels: Labels,
    /// See [`Maps::inferred`].
    inferred: bool,
}

impl Builder<'_> {
    fn ar_into(&mut self, map: &mut DualMap, base: Option<&DualMap>) {
        for &(at, size, name) in &self.ar_ranges {
            let l = self.labels.intern(name);
            add_file(map, at, at + size, l, base);
        }
    }

    fn sections_into(&mut self, map: &mut DualMap, by: SectionsBy) {
        for u in &self.units {
            for s in u.elf().sections().iter().skip(1) {
                if s.name.is_empty() {
                    continue;
                }
                let name = match by {
                    SectionsBy::Name => String::from_utf8_lossy(s.name).into_owned(),
                    SectionsBy::Escaped => format!("[section {}]", String::from_utf8_lossy(s.name)),
                    SectionsBy::Flags => flags_label(s.flags),
                    SectionsBy::Member => u.name.clone(),
                };
                let l = self.labels.intern(&name);
                let vm_size = if s.is_alloc() { s.size } else { 0 };
                let (fs, fe) = u.section_file(s);
                let Some(vm) = to_vm(s.addr, u.index_base + s.index as u64, self.object) else {
                    continue;
                };
                map.add_range(vm, vm_size.min(u64::MAX - vm), fs, fe - fs, l);
            }
        }
    }

    fn segments_into(&mut self, map: &mut DualMap, escaped: bool) {
        for u in &self.units {
            for p in u
                .image()
                .iter()
                .flat_map(|i| i.segments())
                .filter(|p| p.kind == SegmentType::LOAD)
            {
                let l = self
                    .labels
                    .intern(&segment_label(p.index, p.flags, escaped));
                let (fs, fe) = u.file_range(p.offset, p.filesz);
                map.add_range(p.vaddr, p.memsz.min(u64::MAX - p.vaddr), fs, fe - fs, l);
            }
        }
        for u in &self.units {
            for p in u
                .image()
                .iter()
                .flat_map(|i| i.segments())
                .filter(|p| p.kind == SegmentType::TLS)
            {
                let l = self.labels.intern("TLS");
                let (fs, fe) = u.file_range(p.offset, p.filesz);
                map.add_range(p.vaddr, p.memsz.min(u64::MAX - p.vaddr), fs, fe - fs, l);
            }
        }
    }

    fn headers_into(&mut self, map: &mut DualMap, base: Option<&DualMap>) {
        for u in &self.units {
            let (hs, hn) = u.elf().header_range();
            let (ss, sn) = u.elf().section_headers_range();
            let (ps, pn) = u.elf().program_headers_range();
            for (at, size, name) in [
                (hs, hn, ELF_HEADER),
                (ss, sn, ELF_SECTION_HEADERS),
                (ps, pn, ELF_PROGRAM_HEADERS),
            ] {
                let (s, e) = u.file_range(at, size);
                let l = self.labels.intern(name);
                add_file(map, s, e, l, base);
            }
        }
    }

    /// bloaty's `AddCatchAll`, for a source other than the base.
    fn catch_all(&mut self, map: &mut DualMap, base: &DualMap, segments: bool) {
        if !segments {
            self.sections_into(map, SectionsBy::Escaped);
            self.headers_into(map, Some(base));
        }
        self.segments_into(map, true);
        let l = self.labels.intern(UNMAPPED);
        map.add_file(0, self.data.len() as u64, l, base);
    }

    /// bloaty's `DisassembleFindReferences`: data that nothing in `map`
    /// labels yet, referred to by a function's code, to whoever has the
    /// code (the function, its compile unit, or its line), but for what
    /// `but` leaves out.
    fn references_into(&mut self, map: &mut DualMap, base: &DualMap, but: LeaveOut) {
        if self.object {
            return;
        }
        let mut refs = Vec::new();
        for u in &self.units {
            // (x86's references are absolute addresses, which the
            // relocations say better.)
            let arch = u.elf().header().machine.arch(u.elf().class());
            if !matches!(
                arch,
                turbonop_listing::disasm::Arch::X64 | turbonop_listing::disasm::Arch::Arm64
            ) {
                continue;
            }
            let sections = u.elf().sections();
            let position_independent = u.elf().header().kind != FileType::Executable;
            // (The linker's table of addresses is no line's.)
            let theirs = |s: &Section<'_>| but == LeaveOut::Named && s.name.starts_with(b".got");
            let loaded: Vec<(u64, u64)> = sections
                .iter()
                .filter(|s| s.is_alloc() && !is_table(s) && !theirs(s))
                .map(|s| (s.addr, s.addr.saturating_add(s.size)))
                .collect();
            refs.clear();
            for table in sections.iter().filter(|s| s.kind == SectionType::SYMTAB) {
                for sym in u.elf().symbols_in(table) {
                    if sym.kind != SymbolType::FUNC || sym.size == 0 {
                        continue;
                    }
                    let Some(s) = sections.get(sym.shndx as usize) else {
                        continue;
                    };
                    if !s.is_alloc() || s.kind == SectionType::NOBITS || sym.value < s.addr {
                        continue;
                    }
                    let data = u.elf().section_data(s);
                    let Ok(start) = usize::try_from(sym.value - s.addr) else {
                        continue;
                    };
                    let Some(code) = data.get(start..) else {
                        continue;
                    };
                    let code = &code[..code
                        .len()
                        .min(usize::try_from(sym.size).unwrap_or(usize::MAX))];
                    turbonop_listing::disasm::references(
                        arch,
                        position_independent,
                        code,
                        sym.value,
                        &mut refs,
                    );
                }
            }
            let pieces = if but == LeaveOut::Nothing {
                Vec::new()
            } else {
                let names = names_of(u.elf(), u.thread_storage());
                crate::charging::leave_out(&mut refs, but.ranges(&names))
            };
            crate::charging::charge(map, base, &refs, &loaded, &pieces);
        }
    }

    /// Vtables, to the compile unit that defines them.
    fn vtables_into(&self, map: &mut DualMap, base: &DualMap) {
        for u in &self.units {
            if u.image().is_some() {
                let names = names_of(u.elf(), u.thread_storage());
                crate::charging::vtables(
                    map,
                    base,
                    u.elf().data(),
                    u.elf().class() == turbonop_elf::Class::Elf64,
                    &names,
                    0,
                );
            }
        }
    }

    /// Whether it is a linked image without a symbol table.
    fn stripped(&self) -> bool {
        !self.object
            && !self
                .units
                .iter()
                .flat_map(|u| u.elf().sections())
                .any(|s| s.kind == SectionType::SYMTAB)
    }

    /// `source` names symbols: short (`symbols`), as mangled, or in full.
    fn symbols_into(
        &mut self,
        map: &mut DualMap,
        base: &DualMap,
        source: Source,
        debug: Option<&Elf<'_>>,
        crates: &Crates,
    ) {
        let mut demangler = Demangler::new();
        let mut buf = String::new();
        // A linked image's separate debug file (or MiniDebugInfo) has the
        // symbol table bloaty reads (a stripped image has none): its
        // symbols' addresses are the image's.
        if let Some(d) = debug
            && !self.object
            && let Some(image) = self.units.first()
        {
            let sections = d.sections();
            for table in sections.iter().filter(|s| s.kind == SectionType::SYMTAB) {
                for sym in d.symbols_in(table).iter().skip(1) {
                    if sym.kind == SymbolType::SECTION
                        || sym.shndx == section_index::UNDEF
                        || sym.shndx >= section_index::LORESERVE
                        || sym.size == 0
                        || !sections
                            .get(sym.shndx as usize)
                            .is_some_and(Section::is_alloc)
                    {
                        continue;
                    }
                    let Some(at) = image.symbol_vm(sym, false) else {
                        continue;
                    };
                    let name = symbol_name(sym, source, crates, Some(at), &mut demangler, &mut buf);
                    let l = self.labels.intern(&name);
                    map.add_vm(at, at.saturating_add(sym.size), l, base);
                }
            }
            return;
        }
        // Stripped, with none: what the image still shows.
        if self.stripped() {
            for (start, end, name) in crate::stripped::labels(self.data, source, crates) {
                self.inferred = true;
                let l = self.labels.intern(&name);
                map.add_vm(start, end, l, base);
            }
            return;
        }
        for u in &self.units {
            let sections = u.elf().sections();
            for table in sections.iter().filter(|s| s.kind == SectionType::SYMTAB) {
                for sym in u.elf().symbols_in(table).iter().skip(1) {
                    if sym.kind == SymbolType::SECTION
                        || sym.shndx == section_index::UNDEF
                        || sym.size == 0
                    {
                        continue;
                    }
                    let at = (!self.object).then_some(sym.value);
                    let name = symbol_name(sym, source, crates, at, &mut demangler, &mut buf);
                    let l = self.labels.intern(&name);
                    if sym.shndx < section_index::LORESERVE
                        && let Some(s) = sections.get(sym.shndx as usize)
                        && !s.is_alloc()
                    {
                        // Not loaded: by file offset.
                        let at = s.offset.wrapping_add(sym.value.wrapping_sub(s.addr));
                        let (fs, fe) = u.file_range(at, sym.size);
                        map.add_file(fs, fe, l, base);
                        continue;
                    }
                    if let Some(vm) = u.symbol_vm(sym, self.object) {
                        map.add_vm(vm, vm.saturating_add(sym.size), l, base);
                    }
                }
            }
        }
    }

    /// bloaty's `ReadELFTables`: table entries charged to the symbol at
    /// the address they describe.
    fn tables_into(&mut self, map: &mut DualMap, base: &DualMap) {
        let object = self.object;
        for u in &self.units {
            let sections = u.elf().sections();
            let charge = |map: &mut DualMap, vm: Option<u64>, at: u64, size: u64| {
                if let Some(vm) = vm
                    && let Some(e) = map.vm.get(vm)
                {
                    let (fs, fe) = u.file_range(at, size);
                    map.add_file(fs, fe, e.label, base);
                }
            };
            for s in sections {
                match s.kind {
                    SectionType::SYMTAB | SectionType::DYNSYM => {
                        let entry = if u.elf().class() == turbonop_elf::Class::Elf64 {
                            24
                        } else {
                            16
                        };
                        let stride = if s.entsize == 0 { entry } else { s.entsize };
                        let strings = sections
                            .get(s.link as usize)
                            .filter(|t| t.kind == SectionType::STRTAB);
                        for sym in u.elf().symbols_in(s).iter().skip(1) {
                            if sym.kind == SymbolType::SECTION || sym.shndx == section_index::UNDEF
                            {
                                continue;
                            }
                            let vm = u.symbol_vm(sym, object);
                            if !sym.name.is_empty()
                                && let Some(t) = strings
                            {
                                // The name, and its terminator.
                                let name_at = t.offset.saturating_add(u64::from(sym.name_offset));
                                charge(map, vm, name_at, sym.name.len() as u64 + 1);
                            }
                            charge(map, vm, s.offset + sym.index as u64 * stride, stride);
                        }
                    }
                    SectionType::RELA | SectionType::REL => {
                        for r in u.elf().relocations_in(s) {
                            let vm = to_vm(r.offset, u.index_base + u64::from(s.info), object);
                            charge(map, vm, r.file_offset, r.size);
                        }
                    }
                    _ => {}
                }
                // (Not an object, so an image.)
                if !object && let Some(image) = u.image() {
                    let entries = match s.name {
                        b".eh_frame" => image.eh_frame(s),
                        b".eh_frame_hdr" => image.eh_frame_hdr(s),
                        _ => Vec::new(),
                    };
                    for e in entries {
                        charge(map, Some(e.pc), s.offset + e.offset, e.size);
                    }
                }
            }
        }
    }
}

/// What the symbol table of `elf` names in memory. `storage`: see
/// [`Unit::thread_storage`].
fn names_of<'d>(elf: &Elf<'d>, storage: Option<(u64, u64)>) -> Vec<Named<'d>> {
    let sections = elf.sections();
    sections
        .iter()
        .filter(|s| s.kind == SectionType::SYMTAB)
        .flat_map(|table| elf.symbols_in(table))
        .filter(|sym| {
            sym.kind != SymbolType::SECTION
                && sym.shndx != section_index::UNDEF
                && sections
                    .get(sym.shndx as usize)
                    .is_some_and(Section::is_alloc)
        })
        .filter_map(|sym| Some((symbol_address(&sym, storage)?, sym)))
        .map(|(start, sym)| Named {
            start,
            end: start.saturating_add(sym.size),
            name: sym.name,
            // (The linker makes a hidden symbol local, but it was one every
            // object could refer to.)
            strong: match sym.bind {
                SymbolBinding::GLOBAL => true,
                SymbolBinding::LOCAL => sym.visibility != SymbolVisibility::DEFAULT,
                _ => false,
            },
        })
        .collect()
}

/// Whether `s` is a table for the loader or the unwinder, each of whose
/// entries is some symbol's (see `tables_into`) or no one's: not data of
/// whoever takes its address (the C runtime registers all of `.eh_frame`;
/// a static executable relocates itself from `.rela.dyn`).
fn is_table(s: &Section<'_>) -> bool {
    !matches!(s.kind, SectionType::PROGBITS | SectionType::NOBITS)
        || matches!(s.name, b".eh_frame" | b".eh_frame_hdr")
}

/// Labels `[start, end)` of the file: translated through `base` when
/// there is one (a source), directly when not (the base itself).
fn add_file(map: &mut DualMap, start: u64, end: u64, label: Label, base: Option<&DualMap>) {
    if start >= end {
        return;
    }
    match base {
        Some(b) => {
            map.add_file(start, end, label, b);
        }
        None => map.file.add(start, end, label),
    }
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

/// `compileunits` from an ELF file's own DWARF.
/// `in_input`: where in the input `elf` is, whose DWARF bytes are then
/// charged too; none for a separate debug file. `storage`: the image's
/// [`Unit::thread_storage`].
fn elf_compile_units(
    elf: &Elf<'_>,
    in_input: Option<u64>,
    file_len: u64,
    labels: &mut Labels,
    map: &mut DualMap,
    base: &DualMap,
    storage: Option<(u64, u64)>,
) {
    // Compressed sections' contents are not the file's bytes to charge.
    let input = crate::dwarf_units::DwarfInput {
        endian: elf.endian(),
        sections: turbonop_debuginfo::decompress::elf_dwarf_sections(elf, in_input),
        code_at: None,
        moved: 0,
        first_section: first_section(elf),
        thread_storage: storage.map(|s| s.0),
        data_at: Vec::new(),
    };
    // Symbol sizes, by start address, for variables' locations.
    let sizes = crate::charging::sizes(&names_of(elf, storage));
    crate::dwarf_units::compile_units(&input, &sizes, file_len, labels, map, base);
}

/// `inlines` from an ELF file's DWARF line tables.
fn elf_inlines(
    elf: &Elf<'_>,
    labels: &mut Labels,
    map: &mut DualMap,
    base: &DualMap,
    with_line: bool,
) {
    let input = crate::dwarf_units::DwarfInput {
        endian: elf.endian(),
        sections: turbonop_debuginfo::decompress::elf_dwarf_sections(elf, None),
        code_at: None,
        moved: 0,
        first_section: first_section(elf),
        thread_storage: None,
        data_at: Vec::new(),
    };
    if with_line {
        crate::dwarf_units::inlines(&input, labels, map, base);
    } else {
        crate::dwarf_units::source_files(&input, labels, map, base);
    }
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
    let mut short = String::new();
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
            short.clear();
            let shown = if demangler.demangle_short_into(&raw, &mut short) {
                short.clone()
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
    let mut units = Vec::new();
    let mut ar_ranges = Vec::new();
    let mut object = false;
    let mut index_base = 0u64;
    if Archive::is_archive(data) {
        object = true;
        let ar = Archive::parse(data)?;
        ar_ranges.push((0, 8, AR_HEADERS));
        for m in ar.members() {
            let end = m.data_offset + m.data.len() as u64;
            ar_ranges.push((m.header_offset, m.data_offset - m.header_offset, AR_HEADERS));
            ar_ranges.push((end, m.end().saturating_sub(end), AR_HEADERS));
            match m.kind {
                MemberKind::SymbolTable | MemberKind::EcSymbolTable | MemberKind::XfgHashMap => {
                    ar_ranges.push((m.data_offset, m.data.len() as u64, AR_SYMBOLS));
                }
                MemberKind::LongNames => {
                    ar_ranges.push((m.data_offset, m.data.len() as u64, AR_HEADERS));
                }
                MemberKind::File => match Elf::parse(m.data) {
                    Ok(elf) => {
                        let n = u64::from(elf.header().shnum);
                        units.push(Unit {
                            file: ImageFile::from_elf(elf),
                            offset: m.data_offset,
                            name: String::from_utf8_lossy(&m.name).into_owned(),
                            index_base,
                        });
                        index_base += n;
                    }
                    Err(_) => ar_ranges.push((m.data_offset, m.data.len() as u64, AR_NON_ELF)),
                },
            }
        }
    } else {
        let elf = Elf::parse(data)?;
        if elf.header().kind == FileType::Relocatable {
            object = true;
        }
        units.push(Unit {
            file: ImageFile::from_elf(elf),
            offset: 0,
            name: file_name.to_string(),
            index_base: 0,
        });
    }
    if units.is_empty() && ar_ranges.is_empty() {
        return Err(Error::new(ErrorKind::Malformed, 0, "ELF input"));
    }
    let mut b = Builder {
        data,
        units,
        ar_ranges,
        object,
        labels: Labels::default(),
        inferred: false,
    };

    // The base map: the segments source, then the catch-all.
    let mut base = DualMap::default();
    b.ar_into(&mut base, None);
    if object {
        b.sections_into(&mut base, SectionsBy::Flags);
    } else {
        b.segments_into(&mut base, false);
    }
    b.headers_into(&mut base, None);
    b.segments_into(&mut base, true);
    let unmapped = b.labels.intern(UNMAPPED);
    base.file.add(0, data.len() as u64, unmapped);
    base.vm.compress();
    base.file.compress();

    let mut sections = DualMap::default();
    b.sections_into(&mut sections, SectionsBy::Name);
    let starts = Starts::of(&sections, |_| true, []);

    let mut out = Vec::new();
    for &source in sources {
        let mut map = DualMap::default();
        // An archive's own structures are its architecture's and the input
        // file's too.
        if !matches!(source, Source::Archs | Source::InputFiles) {
            b.ar_into(&mut map, Some(&base));
        }
        match source {
            Source::Segments => {
                if object {
                    b.sections_into(&mut map, SectionsBy::Flags);
                } else {
                    b.segments_into(&mut map, false);
                }
                b.catch_all(&mut map, &base, true);
            }
            Source::Sections => {
                b.sections_into(&mut map, SectionsBy::Name);
                b.catch_all(&mut map, &base, false);
            }
            Source::ArMembers => {
                b.sections_into(&mut map, SectionsBy::Member);
                for i in 0..b.units.len() {
                    let u = &b.units[i];
                    let (s, e) = (u.offset, u.offset + u.elf().data().len() as u64);
                    let l = b.labels.intern(&u.name.clone());
                    map.add_file(s, e, l, &base);
                }
                b.catch_all(&mut map, &base, false);
            }
            Source::Symbols
            | Source::RawSymbols
            | Source::FullSymbols
            | Source::Crates
            | Source::CrateOrigins => {
                b.symbols_into(&mut map, &base, source, debug.as_ref(), crates);
                b.references_into(&mut map, &base, LeaveOut::Nothing);
                b.tables_into(&mut map, &base);
                b.catch_all(&mut map, &base, false);
            }
            Source::Archs => {
                let name = b.units.first().map_or_else(
                    || String::from("unknown"),
                    |u| machine_name(u.elf().header().machine),
                );
                let l = b.labels.intern(&name);
                map.fill_from(&base, |_| l);
            }
            Source::InputFiles => {
                let l = b.labels.intern(file_name);
                map.fill_from(&base, |_| l);
            }
            Source::CompileUnits => {
                // From DWARF, for linked files (bloaty refuses objects,
                // whose debug information needs relocating).
                if !object {
                    if let Some(d) = &debug {
                        elf_compile_units(
                            d,
                            None,
                            data.len() as u64,
                            &mut b.labels,
                            &mut map,
                            &base,
                            b.units.first().and_then(Unit::thread_storage),
                        );
                    }
                    for u in &b.units {
                        elf_compile_units(
                            u.elf(),
                            Some(u.offset),
                            data.len() as u64,
                            &mut b.labels,
                            &mut map,
                            &base,
                            u.thread_storage(),
                        );
                    }
                    b.references_into(&mut map, &base, LeaveOut::Strong);
                    b.vtables_into(&mut map, &base);
                    b.tables_into(&mut map, &base);
                }
                b.catch_all(&mut map, &base, false);
            }
            Source::Inlines | Source::SourceFiles => {
                if !object {
                    let with_line = source == Source::Inlines;
                    match &debug {
                        Some(d) => elf_inlines(d, &mut b.labels, &mut map, &base, with_line),
                        None => {
                            for u in &b.units {
                                elf_inlines(u.elf(), &mut b.labels, &mut map, &base, with_line);
                            }
                        }
                    }
                    b.references_into(&mut map, &base, LeaveOut::Named);
                    // (A symbol's entry, or an unwind entry, describes a
                    // function: no line of it, but all of one file.)
                    if !with_line {
                        b.tables_into(&mut map, &base);
                    }
                }
                b.catch_all(&mut map, &base, false);
            }
            // PE notions.
            Source::Groups | Source::Libraries => {
                b.catch_all(&mut map, &base, false);
            }
        }
        map.vm.compress();
        map.file.compress();
        out.push((source, map));
    }
    Ok(Maps {
        inferred: b.inferred,
        labels: b.labels,
        base,
        sources: out,
        file_size: data.len() as u64,
        absorb_padding: true,
        starts,
    })
}

#[cfg(test)]
#[path = "elf_tests.rs"]
mod tests;
