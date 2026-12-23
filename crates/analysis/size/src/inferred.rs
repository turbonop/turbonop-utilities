//! The functions of an image that no symbol names, found from what the
//! image keeps when it is stripped.
//!
//! - Tables: a PE image's `.pdata`, call frame information (`.eh_frame`),
//!   a Mach-O image's `LC_FUNCTION_STARTS` (or compact unwind
//!   information), and a WebAssembly module's functions. All but Mach-O's
//!   say where each function ends, too.
//! - Names: exports and dynamic symbols, and symbols that record no size.
//! - References: the entry point, the initializers, pointers in data, and
//!   the calls of code already found, followed until they find no more (a
//!   32-bit x86 image has no tables, and x64's leave out leaf functions).
//!
//! A function whose end nothing records is taken to run to the next one
//! (less the padding between), so its extent, unlike its start, is a guess.
//! One with no name is called `sub_` and its address, `sub_1400012a0`; a
//! WebAssembly module's, by its place among the module's own, `func[3]`.

use std::collections::BTreeMap;

use turbonop_image::{AnyImage, Arch, ExportTarget, ImageView, SymbolKind as ImageKind};
use turbonop_pe_image::exception::{Arm64PackedUnwind, Arm64Xdata, RuntimeFunction};
use turbonop_xref::{CodeRef, Memory, Via};

use crate::Section;
use crate::crates::Crates;
use crate::sources::Source;
use crate::symbols::{Symbol, SymbolKind};

/// A function no symbol gives the extent of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub start: u64,
    /// Where it ends (exclusive).
    pub end: u64,
    /// Its name: the image's (an export's, a symbol's), if `named`, else
    /// one made of where it is.
    pub name: String,
    pub named: bool,
}

impl Function {
    /// The kind of symbol it is: a name the image gives, or none.
    pub fn kind(&self) -> SymbolKind {
        if self.named {
            SymbolKind::Public
        } else {
            SymbolKind::Inferred
        }
    }
}

/// Something that refers to an address, which may be a function's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Reference {
    /// What it refers to.
    pub to: u64,
    pub how: How,
    /// Where it is.
    pub from: u64,
}

/// How something refers to an address: the surest that it is a function's
/// first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum How {
    Call,
    Jump,
    /// A pointer to it, in data.
    Pointer,
    /// Code that computes its address.
    Address,
}

/// Which functions to look for.
#[derive(Clone, Copy, Debug)]
pub enum Wanted<'a> {
    /// Every one the image shows.
    All,
    /// Those something refers to: these references (code's that symbols
    /// name), the image's pointers, and what they lead to.
    ReferredTo(&'a [Reference]),
}

/// A function's start: its end, if something records it, and its name.
#[derive(Clone, Debug, Default)]
struct Start {
    end: Option<u64>,
    name: Option<String>,
}

/// The functions of `image`, whose sections are `sections`, outside
/// `covered` (the ranges its symbols cover: start, end; in any order), by
/// address. `named` are the symbols that give no extent.
pub fn functions(
    image: &AnyImage<'_>,
    sections: &[Section],
    covered: &[(u64, u64)],
    named: &[(u64, &str)],
    wanted: Wanted<'_>,
) -> Vec<Function> {
    let mut search = Search::new(image, sections, covered);
    let recorded = search.recorded(named);
    let mut references = image_references(image);
    match wanted {
        Wanted::All => {
            search.starts = recorded;
            references.extend(pointers_in_place(image, sections));
            let mut ranges: Vec<(u64, u64)> = covered.to_vec();
            ranges.extend(search.starts.keys().map(|&s| (s, search.end_of(s))));
            references.extend(search.scan(&ranges));
        }
        Wanted::ReferredTo(more) => {
            references.extend_from_slice(more);
            search.recorded = recorded;
        }
    }
    // What is found refers to more. (`looked`: how many functions there were
    // when what nothing refers to was last looked for.)
    let mut looked = None;
    // 32-bit Windows' exception handling has tables of pointers into
    // functions: which those are shows once the code is read.
    let mut pointers: Vec<Reference> = Vec::new();
    if image.arch() == Arch::X86 && image.pe().is_some() {
        pointers.extend(references.extract_if(.., |r| r.how == How::Pointer));
    }
    loop {
        if references.is_empty() && !pointers.is_empty() {
            // (Aligned ones first: functions', whose code the others may be
            // in.)
            references.extend(pointers.extract_if(.., |r| r.to.is_multiple_of(16)));
            if references.is_empty() {
                references = std::mem::take(&mut pointers);
            }
            search.jumps.sort_unstable();
            references.retain(|r| !search.jumped_over(r.to));
        }
        if references.is_empty() && matches!(wanted, Wanted::All) {
            // (Then what nothing refers to: which may refer to more.)
            if looked != Some(search.starts.len()) {
                looked = Some(search.starts.len());
                references = search.unreferred();
            }
        }
        if references.is_empty() {
            break;
        }
        references.sort_unstable_by_key(|r| (r.how, r.to, r.from));
        references.dedup_by_key(|r| (r.how, r.to));
        let found: Vec<u64> = references.iter().filter_map(|r| search.accept(r)).collect();
        let ranges: Vec<(u64, u64)> = found.iter().map(|&s| (s, search.end_of(s))).collect();
        references = search.scan(&ranges);
    }
    let starts: Vec<u64> = search.starts.keys().copied().collect();
    let mut out: Vec<Function> = Vec::with_capacity(starts.len());
    // (A module's functions are known by index.)
    let indices: BTreeMap<u64, usize> = image
        .wasm()
        .map(|m| bodies(m).enumerate().map(|(i, b)| (b.0, i)).collect())
        .unwrap_or_default();
    for start in starts {
        let end = search.trimmed(start, search.end_of(start));
        if end > start {
            let name = search.starts.get(&start).and_then(|s| s.name.clone());
            let named = name.is_some();
            let name = name.unwrap_or_else(|| match indices.get(&start) {
                Some(i) => format!("func[{i}]"),
                None => format!("sub_{:x}", image.shown_address(start)),
            });
            out.push(Function {
                start,
                end,
                name,
                named,
            });
        }
    }
    out
}

/// What the image itself refers to: its entry point, its initializers, and
/// its pointers (but not those in code: a jump table's).
fn image_references(image: &AnyImage<'_>) -> Vec<Reference> {
    let called = |to: u64| Reference {
        to,
        how: How::Call,
        from: u64::MAX,
    };
    let mut out: Vec<Reference> = image.entry().map(called).into_iter().collect();
    out.extend(image.tls_callbacks().into_iter().map(called));
    for list in image.initializers() {
        out.extend(list.entries.iter().map(|e| called(e.1)));
    }
    out.extend(image.pointer_slots().into_iter().filter_map(|s| {
        Some(Reference {
            to: s.target?,
            how: How::Pointer,
            from: s.address,
        })
    }));
    out
}

/// The pointers in the data of an image linked at its address, which has no
/// relocations to say where they are: the words that are addresses.
fn pointers_in_place(image: &AnyImage<'_>, sections: &[Section]) -> Vec<Reference> {
    let width = image.arch().pointer_size().map_or(0, u64::from);
    // (A module's functions are all known.)
    if image.wasm().is_some() || !image.pointer_slots().is_empty() {
        return Vec::new();
    }
    let base = image
        .pe()
        .map_or(0, |p| p.optional_header().image_base().get());
    let code = |at: u64| {
        sections
            .iter()
            .any(|s| s.code() && at >= s.addr && at - s.addr < s.size.vm.max(s.size.file))
    };
    crate::data::data_words(image, sections, width, |v| {
        v.checked_sub(base).filter(|&at| code(at))
    })
    .into_iter()
    .map(|(from, to)| Reference {
        to,
        how: How::Pointer,
        from,
    })
    .collect()
}

/// The symbols of an image without debug information, as
/// [`crate::symbols::build`] gives them.
fn symbols(image: &AnyImage<'_>) -> Vec<Symbol> {
    let none = turbonop_debuginfo::DebugInfo::none(image);
    crate::model::model(image, &none)
        .and_then(|m| crate::symbols::build(image, &none, &m))
        .unwrap_or_default()
}

/// What `source` (one that names symbols) labels the stripped image `data`
/// with: each symbol's start, end, and name (or crate, one of `crates`).
pub(crate) fn labels(data: &[u8], source: Source, crates: &Crates) -> Vec<(u64, u64, String)> {
    let Ok(image) = AnyImage::parse(data) else {
        return Vec::new();
    };
    let named = image.symbols();
    let mut raw: turbonop_hash::Map<u64, &[u8]> = turbonop_hash::Map::default();
    for s in &named {
        raw.entry(s.address).or_insert(s.name);
    }
    let mut demangler = turbonop_demangle::itanium::Demangler::new();
    let mut buf = String::new();
    symbols(&image)
        .into_iter()
        .filter(|s| s.size.vm > 0)
        .map(|s| {
            let name = match raw.get(&s.addr) {
                Some(raw) if s.kind == SymbolKind::Public => {
                    let at = Some(s.addr);
                    crate::elf::shown_name(raw, source, crates, at, &mut demangler, &mut buf)
                }
                _ if source.is_crates() => crates
                    .label(source, &s.name, None, Some(s.addr))
                    .unwrap_or(s.name),
                _ => s.name,
            };
            (s.addr, s.addr.saturating_add(s.size.vm), name)
        })
        .collect()
}

/// The function `name` (an export's, or `sub_1400012a0`) of the stripped
/// ELF or Mach-O image `data`, to disassemble.
///
/// # Errors
///
/// If no function has the name, or several could.
pub(crate) fn function<'d>(
    data: &'d [u8],
    name: &str,
) -> Result<crate::disasm::Function<'d>, String> {
    let none = || format!("no function named '{name}'");
    let image = AnyImage::parse(data).map_err(|e| e.to_string())?;
    if image.kind() != turbonop_image::FileType::Linked {
        return Err(none());
    }
    let sections = image.sections();
    let code = |at: u64| {
        sections
            .iter()
            .any(|s| s.contains(at) && s.flags.contains(turbonop_image::SectionFlags::CODE))
    };
    let mut names: Vec<(u64, String)> = Vec::new();
    let mut found = None;
    let mut alone = crate::lookup::Lookup::new(name);
    // (In full, then as short as the symbols source's.)
    for source in [Source::FullSymbols, Source::Symbols, Source::RawSymbols] {
        for (start, end, label) in labels(data, source, &Crates::default()) {
            if code(start) {
                if label == name || label.strip_prefix('_') == Some(name) {
                    found.get_or_insert((start, end));
                } else if source == Source::FullSymbols {
                    alone.offer(start, &label, || (start, end));
                }
            }
            if source == Source::Symbols {
                names.push((start, label));
            }
        }
    }
    let (start, end) = match found {
        Some(f) => f,
        None => alone.take().map_err(|e| e.describe("function"))?,
    };
    let code = image.bytes_at(start, end - start).ok_or_else(none)?;
    let shown = names
        .iter()
        .find(|n| n.0 == start)
        .map_or_else(|| name.to_string(), |n| n.1.clone());
    let arch = image.arch();
    let elf = image.elf();
    Ok(crate::disasm::Function {
        name: shown,
        isa: arch,
        // (No symbol says which instruction set: the first instruction's.)
        thumb: arch == Arch::Arm && image.entry().is_some_and(|e| e & 1 == 1),
        data: None,
        address: start,
        code,
        symbols: names,
        riscv_arch: elf.and_then(|e| e.riscv_arch().map(str::to_string)),
        big_endian: image.endian() == turbonop_core::Endian::Big,
        mips_flags: elf
            .filter(|_| matches!(arch, Arch::Mips | Arch::Mips64))
            .map_or(0, |e| e.header().flags),
    })
}

struct Search<'a, 'd> {
    image: &'a AnyImage<'d>,
    arch: Arch,
    mode: turbonop_isa_code::Mode,
    /// Absolute addresses in code less the image's.
    bias: u64,
    /// The code sections' extents in the file, by address.
    code: Vec<(u64, u64)>,
    /// What symbols cover, by address, apart.
    covered: Vec<(u64, u64)>,
    /// The functions found.
    starts: BTreeMap<u64, Start>,
    /// What the image records of functions not (yet) found.
    recorded: BTreeMap<u64, Start>,
    /// The code read, by start.
    scanned: BTreeMap<u64, u64>,
    /// The jumps read: where each is, and where it goes.
    jumps: Vec<(u64, u64)>,
    /// Of 32-bit ARM's code, whether it is A32 (which its symbols said, but
    /// for the entry point's), and whether its instructions and its
    /// literals are big-endian.
    a32: Option<(bool, bool)>,
}

/// The range of `ranges` (by address, apart) that `at` is in.
fn range_at(ranges: &[(u64, u64)], at: u64) -> Option<(u64, u64)> {
    let i = ranges.partition_point(|r| r.0 <= at).checked_sub(1)?;
    ranges.get(i).copied().filter(|r| at < r.1)
}

/// The linker's import stubs: code, but no functions of the image's.
fn is_stubs(section: &str) -> bool {
    section == ".plt"
        || section.starts_with(".plt.")
        || section == ".iplt"
        || section.ends_with(",__stubs")
        || section.ends_with(",__auth_stubs")
        || section.ends_with(",__stub_helper")
        || section.ends_with(",__objc_stubs")
}

impl<'a, 'd> Search<'a, 'd> {
    fn new(image: &'a AnyImage<'d>, sections: &[Section], covered: &[(u64, u64)]) -> Self {
        let mut code: Vec<(u64, u64)> = sections
            .iter()
            .filter(|s| s.code() && !is_stubs(&s.name))
            // (A PE section's file size is padded past its contents.)
            .map(|s| {
                let size = if s.size.vm > 0 {
                    s.size.file.min(s.size.vm)
                } else {
                    s.size.file
                };
                (s.addr, s.addr.saturating_add(size))
            })
            .filter(|r| r.0 < r.1)
            .collect();
        code.sort_unstable();
        let mut sorted = covered.to_vec();
        sorted.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(sorted.len());
        for (start, end) in sorted {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        Search {
            image,
            arch: image.arch(),
            mode: crate::disasm::code_mode(image),
            // (A PE image's nodes are at RVAs.)
            bias: image
                .pe()
                .map_or(0, |p| p.optional_header().image_base().get()),
            code,
            covered: merged,
            starts: BTreeMap::new(),
            recorded: BTreeMap::new(),
            scanned: BTreeMap::new(),
            jumps: Vec::new(),
            a32: a32(image),
        }
    }

    /// `at` as an instruction's address (32-bit ARM's and MIPS's say in the
    /// low bit how the code is read), if one can be there.
    fn instruction(&self, at: u64) -> Option<u64> {
        let (at, align) = match self.arch {
            Arch::X64 | Arch::X86 | Arch::Wasm32 | Arch::Wasm64 => (at, 1),
            Arch::Arm | Arch::Mips | Arch::Mips64 => (at & !1, 2),
            Arch::RiscV32 | Arch::RiscV64 => (at, 2),
            _ => (at, 4),
        };
        (at % align == 0).then_some(at)
    }

    /// `at`, if it is in code no symbol covers.
    fn uncovered(&self, at: u64) -> Option<u64> {
        let at = self.instruction(at)?;
        (range_at(&self.code, at).is_some() && range_at(&self.covered, at).is_none()).then_some(at)
    }

    /// The functions the image and `named` record, outside what symbols
    /// cover.
    fn recorded(&self, named: &[(u64, &str)]) -> BTreeMap<u64, Start> {
        let mut out: BTreeMap<u64, Start> = BTreeMap::new();
        for (at, end) in tables(self.image) {
            if let Some(at) = self.uncovered(at) {
                let s = out.entry(at).or_default();
                s.end = s.end.max(end.filter(|&e| e > at));
            }
        }
        for &(at, name) in named {
            if let Some(at) = self.uncovered(at) {
                let start = out.entry(at).or_default();
                start.name.get_or_insert_with(|| name.to_string());
            }
        }
        // (By source at an address: a symbol table's name before an
        // export's.)
        let mut demangler = turbonop_demangle::Demangler::new();
        for s in self.image.symbols() {
            if s.kind != ImageKind::Function {
                continue;
            }
            let Some(at) = self.uncovered(s.address) else {
                continue;
            };
            // (Inside a function whose extent is recorded, a label.)
            if out
                .range(..at)
                .next_back()
                .and_then(|p| p.1.end)
                .is_some_and(|e| at < e)
            {
                continue;
            }
            let start = out.entry(at).or_default();
            if start.end.is_none() && s.size_recorded {
                start.end = s.size.and_then(|n| at.checked_add(n));
            }
            if start.name.is_none() {
                start.name = Some(demangler.source_name(
                    &String::from_utf8_lossy(s.name),
                    turbonop_demangle::msvc::flags::NO_PTR64,
                    self.image.symbol_prefix(),
                ));
            }
        }
        // (A Mach-O image that exports by its trie alone.)
        for e in self.image.exports() {
            if let (Some(name), ExportTarget::Address(at)) = (e.name, e.target)
                && let Some(start) = self.uncovered(at).and_then(|at| out.get_mut(&at))
                && start.name.is_none()
            {
                start.name = Some(demangler.source_name(
                    &String::from_utf8_lossy(&name),
                    turbonop_demangle::msvc::flags::NO_PTR64,
                    self.image.symbol_prefix(),
                ));
            }
        }
        out
    }

    /// Where the function at `start` ends: as recorded, but not past the
    /// next one, what symbols cover, or its section.
    fn end_of(&self, start: u64) -> u64 {
        let after = start.saturating_add(1);
        let mut end = range_at(&self.code, start).map_or(start, |r| r.1);
        if let Some(e) = self.starts.get(&start).and_then(|s| s.end) {
            end = end.min(e);
        }
        for map in [&self.starts, &self.recorded] {
            if let Some((&next, _)) = map.range(after..).next() {
                end = end.min(next);
            }
        }
        let i = self.covered.partition_point(|r| r.0 <= start);
        self.covered.get(i).map_or(end, |r| end.min(r.0))
    }

    /// Takes what `r` refers to as a function's start, if it is one not
    /// found before.
    fn accept(&mut self, r: &Reference) -> Option<u64> {
        let at = self.uncovered(r.to)?;
        if self.starts.contains_key(&at) {
            return None;
        }
        // The function it is in, if it is in one: recorded, that is the
        // function's own; else the function may end before.
        if let Some((&start, _)) = self.starts.range(..at).next_back() {
            let end = self.end_of(start);
            if at < end {
                let recorded = self.starts.get(&start).is_some_and(|s| s.end.is_some());
                let own = r.how == How::Jump && (start..end).contains(&r.from);
                if recorded || own {
                    return None;
                }
            }
        }
        // (Nor one the tables have, not found yet.)
        if !self.recorded.contains_key(&at)
            && self
                .recorded
                .range(..at)
                .next_back()
                .and_then(|p| p.1.end)
                .is_some_and(|e| at < e)
        {
            return None;
        }
        if matches!(r.how, How::Pointer | How::Address)
            && !self.recorded.contains_key(&at)
            && !self.may_start(at, r.how)
        {
            return None;
        }
        let start = self.recorded.remove(&at).unwrap_or_default();
        self.starts.insert(at, start);
        Some(at)
    }

    /// Whether the code at `at` may be a function's start, by what is before
    /// it: after padding or the end of another, and aligned unless data
    /// points to it. (An address alone can be a jump table's, or a
    /// constant.)
    fn may_start(&self, at: u64, how: How) -> bool {
        if range_at(&self.code, at).is_some_and(|r| r.0 == at) {
            return true;
        }
        // (Right after what a symbol covers.)
        let i = self.covered.partition_point(|r| r.0 < at);
        if i.checked_sub(1).is_some_and(|i| self.covered[i].1 == at) {
            return true;
        }
        match self.arch {
            Arch::X64 | Arch::X86 => {
                (at.is_multiple_of(16) || how == How::Pointer)
                    && at
                        .checked_sub(1)
                        .and_then(|b| self.image.bytes_at(b, 1))
                        .is_some_and(|b| matches!(b, [0xCC | 0x90 | 0xC3 | 0]))
            }
            _ => true,
        }
    }

    /// The functions nothing refers to, in the code taken to be the ends of
    /// those found: each aligned place after padding and an instruction
    /// that doesn't go on to it, that no jump before it goes past. (Only
    /// x86's code is padded so that this tells.)
    fn unreferred(&mut self) -> Vec<Reference> {
        let mut out = Vec::new();
        // (A module's are all known.)
        if self.image.wasm().is_some() {
            return out;
        }
        // (And where each section's code starts.)
        for &(start, _) in &self.code {
            if !self.starts.contains_key(&start)
                && self
                    .image
                    .bytes_at(start, 4)
                    .is_some_and(|b| b != [0; 4] && b != [0xCC; 4])
            {
                out.push(Reference {
                    to: start,
                    how: How::Pointer,
                    from: u64::MAX,
                });
            }
        }
        if !matches!(self.arch, Arch::X64 | Arch::X86) {
            return out;
        }
        self.jumps.sort_unstable();
        for (&start, found) in &self.starts {
            if found.end.is_some() {
                continue;
            }
            let end = self.end_of(start);
            let Some(code) = self.image.bytes_at(start, end.saturating_sub(start)) else {
                continue;
            };
            let first = self.jumps.partition_point(|j| j.0 < start);
            let mut jumps = self.jumps[first..].iter().take_while(|j| j.0 < end);
            let mut next = jumps.next();
            // The farthest a jump before here goes, within the function.
            let mut farthest = start;
            for at in aligned_after(start, end) {
                while let Some(&(_, to)) = next.filter(|j| j.0 < at) {
                    if to < end {
                        farthest = farthest.max(to);
                    }
                    next = jumps.next();
                }
                let (before, after) = code.split_at((at - start) as usize);
                // (A jump to it over `int3`s is one to another function:
                // within one, only `nop`s are jumped over.)
                if farthest > at || farthest == at && before.last() != Some(&0xCC) {
                    continue;
                }
                if ends_before_padding(before) && !matches!(after, [] | [0 | 0xCC, ..]) {
                    out.push(Reference {
                        to: at,
                        how: How::Pointer,
                        from: u64::MAX,
                    });
                }
            }
        }
        out
    }

    /// Whether the function found that `at` is in goes on past it: a jump
    /// before it does (as over an exception handler). (The jumps are
    /// sorted.)
    fn jumped_over(&self, at: u64) -> bool {
        let Some((&start, _)) = self.starts.range(..at).next_back() else {
            return false;
        };
        let end = self.end_of(start);
        let first = self.jumps.partition_point(|j| j.0 < start);
        at < end
            && self.jumps[first..]
                .iter()
                .take_while(|j| j.0 < at)
                .any(|&(_, to)| to > at && to < end)
    }

    /// The end of the function at `start`, `end`, less the padding before
    /// it (if nothing records the end).
    fn trimmed(&self, start: u64, end: u64) -> u64 {
        if self
            .starts
            .get(&start)
            .is_none_or(|s| s.end.is_some_and(|e| e <= end))
        {
            return end;
        }
        let Some(code) = self.image.bytes_at(start, end.saturating_sub(start)) else {
            return end;
        };
        let mut len = code.len();
        match self.arch {
            Arch::X64 | Arch::X86 => {
                // (Not the zeros a `nop` ends with.)
                if x86_padding(code).is_none() {
                    len = before_zeros(code);
                }
                while let Some(n) = x86_padding(&code[..len]).filter(|&n| n < len) {
                    len -= n;
                }
            }
            // (A jump's delay slot is a `nop` like any other.)
            Arch::Mips | Arch::Mips64 => {}
            arch => {
                // (The instruction that does nothing; or none at all.)
                let nop: u32 = match arch {
                    Arch::Arm64 => 0xD503_201F,
                    Arch::LoongArch32 | Arch::LoongArch64 => 0x0340_0000,
                    Arch::RiscV32 | Arch::RiscV64 => 0x0000_0013,
                    Arch::PowerPc | Arch::PowerPc64 => 0x6000_0000,
                    _ => 0,
                };
                let nop = if self.mode.big && arch != Arch::Arm64 {
                    nop.to_be_bytes()
                } else {
                    nop.to_le_bytes()
                };
                while len > 4
                    && len % 4 == 0
                    && (code[len - 4..len] == nop || code[len - 4..len] == [0; 4])
                {
                    len -= 4;
                }
            }
        }
        start + len as u64
    }

    /// What the code in `ranges` refers to in code no symbol covers, but
    /// for what was read before.
    fn scan(&mut self, ranges: &[(u64, u64)]) -> Vec<Reference> {
        if self.image.wasm().is_some() {
            return Vec::new();
        }
        let mut pieces: Vec<(u64, &'d [u8])> = Vec::new();
        for &(start, end) in ranges {
            let read = self.scanned.range(..=start).next_back();
            let Some(section) = range_at(&self.code, start) else {
                continue;
            };
            let end = end.min(section.1);
            if read.is_some_and(|(_, &e)| start < e) || end <= start {
                continue;
            }
            if let Some(code) = self.image.bytes_at(start, end - start) {
                self.scanned.insert(start, end);
                // (A long run of code, by parts: what symbols cover is one.)
                const PART: usize = 1 << 16;
                for (i, part) in code.chunks(PART).enumerate() {
                    pieces.push((start + (i * PART) as u64, part));
                }
            }
        }
        let this = &*self;
        let image_base = this.image.pe().map(|_| 0);
        let found = turbonop_par::map_balanced(&pieces, 16, |&(start, code)| {
            let mut refs: Vec<CodeRef> = Vec::new();
            match this.a32 {
                Some(big) => turbonop_xref::scan_a32(code, start, this.bias, big, &mut refs),
                None => turbonop_xref::scan_with(
                    this.arch,
                    this.mode,
                    code,
                    start,
                    image_base,
                    this.bias,
                    &Memory::NONE,
                    &mut refs,
                ),
            }
            refs.iter()
                // (A call of what follows it is how code finds where it is.)
                .filter(|r| r.via != Via::Call || r.to <= r.from || r.to - r.from > 8)
                .filter_map(|r| {
                    let how = match r.via {
                        Via::Call => How::Call,
                        Via::Jump => How::Jump,
                        Via::AddressOf => How::Address,
                        _ => return None,
                    };
                    let to = this.uncovered(r.to)?;
                    Some(Reference {
                        to,
                        how,
                        from: r.from,
                    })
                })
                .collect::<Vec<Reference>>()
        });
        let found: Vec<Reference> = found.into_iter().flatten().collect();
        let jumps = found.iter().filter(|r| r.how == How::Jump);
        self.jumps.extend(jumps.map(|r| (r.from, r.to)));
        found
    }
}

/// How `image`'s code is read, if it is 32-bit ARM's A32: as its entry
/// point is (see [`Search::a32`]).
fn a32(image: &AnyImage<'_>) -> Option<(bool, bool)> {
    const EF_ARM_BE8: u32 = 0x0080_0000;
    let header = image.elf()?.header();
    let a32 = image.arch() == Arch::Arm && header.entry != 0 && header.entry & 1 == 0;
    let big = image.endian() == turbonop_core::Endian::Big;
    a32.then_some((big && header.flags & EF_ARM_BE8 == 0, big))
}

/// How much of x86 code `code` is before the zeros it is padded with at the
/// end. (A few can be an instruction's: the last of a call's or a jump's
/// offset, or of what a return takes off the stack.)
fn before_zeros(code: &[u8]) -> usize {
    let zeros = code.iter().rev().take_while(|&&b| b == 0).count();
    let len = code.len() - zeros;
    if zeros < 4 {
        return code.len();
    }
    let own = match &code[..len] {
        [.., 0xE8 | 0xE9] => 4,
        [.., 0xE8 | 0xE9, _] => 3,
        [.., 0xE8 | 0xE9, _, _] => 2,
        [.., 0xE8 | 0xE9, _, _, _] | [.., 0xC2, _] => 1,
        _ => 0,
    };
    len + own
}

/// Whether x86 code `code` ends with padding after an instruction that
/// doesn't go on to what follows: a return, a jump, or a trap (or
/// anything, before an `int3`).
fn ends_before_padding(mut code: &[u8]) -> bool {
    let mut padded = false;
    while let Some(n) = x86_padding(code) {
        if code.last() == Some(&0xCC) {
            return true;
        }
        padded = true;
        code = &code[..code.len() - n];
    }
    padded
        && matches!(
            code,
            [.., 0xC3]
                | [.., 0xC2, _, _]
                | [.., 0xEB, _]
                | [.., 0xE9, _, _, _, _]
                | [.., 0x0F, 0x0B]
        )
}

/// How many bytes the padding instruction `code` ends with takes: `int3`,
/// or a `nop` of any length (`nop dword [rax + rax + 0]`, with prefixes).
fn x86_padding(code: &[u8]) -> Option<usize> {
    let mut n = match code {
        [.., 0xCC] => return Some(1),
        [.., 0x90] => 1,
        [.., 0x0F, 0x1F, 0x84, 0, 0, 0, 0, 0] => 8,
        [.., 0x0F, 0x1F, 0x80, 0, 0, 0, 0] => 7,
        [.., 0x0F, 0x1F, 0x44, 0, 0] => 5,
        [.., 0x0F, 0x1F, 0x40, 0] => 4,
        [.., 0x0F, 0x1F, 0] => 3,
        _ => return None,
    };
    while let Some(0x66 | 0x2E) = code
        .len()
        .checked_sub(n + 1)
        .and_then(|i| code.get(i))
        .filter(|_| n < 15)
    {
        n += 1;
    }
    Some(n)
}

/// The functions the image's tables describe: each one's start, and its end
/// if the table says.
fn tables(image: &AnyImage<'_>) -> Vec<(u64, Option<u64>)> {
    let mut out: Vec<(u64, Option<u64>)> = Vec::new();
    if let Some(pe) = image.pe() {
        out.extend(pdata(pe));
    }
    for f in crate::frames::frames(image) {
        out.push((f.function, f.function.checked_add(f.length)));
    }
    if let Some(m) = image.macho_image() {
        let starts = m.function_starts();
        if starts.is_empty() {
            if let Some(u) = m.unwind_info() {
                out.extend(
                    u.functions(m.image_base())
                        .into_iter()
                        .map(|f| (f.address, None)),
                );
            }
        } else {
            out.extend(starts.into_iter().map(|s| (s, None)));
        }
    }
    if let Some(elf) = image.elf() {
        let word = |at: u64| turbonop_core::u32_at(image.bytes_at(at, 4)?, 0, elf.endian());
        for e in elf.sections().iter().filter_map(|s| elf.arm_exidx(s)) {
            // (Entries alike and next to one another are one.)
            let entries = (0..e.len()).filter_map(|i| e.entry(i, &word));
            out.extend(entries.map(|e| (e.function & !1, None)));
        }
    }
    if let Some(m) = image.wasm() {
        out.extend(bodies(m).map(|(start, end)| (start, Some(end))));
    }
    out
}

/// The multiples of 16 after `start` and before `end`. (None past the top
/// of the address space.)
fn aligned_after(start: u64, end: u64) -> impl Iterator<Item = u64> {
    let first = start
        .checked_add(1)
        .and_then(|s| s.checked_next_multiple_of(16));
    (first.unwrap_or(end)..end).step_by(16)
}

/// Where each of a module's own functions' code is, in order.
fn bodies<'m>(m: &'m turbonop_wasm::Module<'_>) -> impl Iterator<Item = (u64, u64)> + 'm {
    let code_at = m
        .sections()
        .iter()
        .find(|s| s.id == turbonop_wasm::SECTION_CODE)
        .map_or(0, |s| s.contents_offset);
    m.functions().into_iter().map(move |f| {
        // (One out of bounds keeps its place, and is empty.)
        m.body(&f).map_or((u64::MAX, 0), |(at, body)| {
            let start = at.saturating_sub(code_at);
            (start, start + body.len() as u64)
        })
    })
}

/// The functions a PE image's `.pdata` describes. (A part of one, whose
/// unwind data is chained to the first part's, belongs to it if it follows
/// it.)
fn pdata(pe: &turbonop_pe_image::ImageFile<'_>) -> Vec<(u64, Option<u64>)> {
    let arm32 = matches!(
        pe.machine(),
        turbonop_coff::Machine::ARMNT | turbonop_coff::Machine::THUMB
    );
    let mut out: Vec<(u64, u64)> = Vec::new();
    for e in pe.runtime_functions() {
        let (start, length, part) = match e.function {
            RuntimeFunction::X64 { begin, end, unwind } => (
                begin.0,
                end.0.saturating_sub(begin.0),
                pe.x64_unwind_info(unwind)
                    .is_some_and(|u| u.chained().is_some()),
            ),
            RuntimeFunction::Arm { begin, unwind } if arm32 => {
                // (Halfwords.)
                let words = if unwind & 3 == 0 {
                    pe.u32_at_rva(turbonop_core::Rva(unwind))
                        .map_or(0, |w| w & 0x3_FFFF)
                } else {
                    unwind >> 2 & 0x7FF
                };
                (begin.0 & !1, words * 2, unwind & 3 == 2)
            }
            RuntimeFunction::Arm { begin, unwind } => match Arm64PackedUnwind::decode(unwind) {
                Some(p) => (begin.0, p.function_length, p.flag == 2),
                None => (
                    begin.0,
                    Arm64Xdata::parse(pe, turbonop_core::Rva(unwind & !3))
                        .map_or(0, |x| x.function_length),
                    false,
                ),
            },
        };
        let (start, end) = (u64::from(start), u64::from(start) + u64::from(length));
        match out.last_mut() {
            Some(last) if part && last.1 == start => last.1 = end,
            _ => out.push((start, end)),
        }
    }
    out.into_iter().map(|(s, e)| (s, Some(e))).collect()
}

#[cfg(test)]
#[path = "inferred_tests.rs"]
mod tests;
