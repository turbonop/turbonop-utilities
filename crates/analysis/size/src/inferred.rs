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
//! One with no name is called `sub_` and its address ([`unnamed`]).

use std::collections::BTreeMap;

use turbonop_image::{AnyImage, Arch, ExportTarget, ImageView, SymbolKind as ImageKind};
use turbonop_pe_image::exception::{Arm64PackedUnwind, Arm64Xdata, RuntimeFunction};
use turbonop_xref::{CodeRef, Memory, Via};

use crate::Section;

/// A function no symbol gives the extent of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub start: u64,
    /// Where it ends (exclusive).
    pub end: u64,
    /// Its name, if the image exports it (or has a symbol for it).
    pub name: Option<String>,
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
    /// A pointer to it, or code that computes it.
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

/// The name of a function that has none, at `address`: `sub_1400012a0`.
pub fn unnamed(image: &AnyImage<'_>, address: u64) -> String {
    format!("sub_{:x}", image.shown_address(address))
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
            let mut ranges: Vec<(u64, u64)> = covered.to_vec();
            ranges.extend(search.starts.keys().map(|&s| (s, search.end_of(s))));
            references.extend(search.scan(&ranges));
        }
        Wanted::ReferredTo(more) => {
            references.extend_from_slice(more);
            search.recorded = recorded;
        }
    }
    // What is found refers to more.
    while !references.is_empty() {
        references.sort_unstable_by_key(|r| (r.how, r.to, r.from));
        references.dedup_by_key(|r| (r.how, r.to));
        let found: Vec<u64> = references.iter().filter_map(|r| search.accept(r)).collect();
        let ranges: Vec<(u64, u64)> = found.iter().map(|&s| (s, search.end_of(s))).collect();
        references = search.scan(&ranges);
    }
    let starts: Vec<u64> = search.starts.keys().copied().collect();
    let mut out: Vec<Function> = Vec::with_capacity(starts.len());
    for start in starts {
        let end = search.trimmed(start, search.end_of(start));
        if end > start {
            let name = search.starts.get(&start).and_then(|s| s.name.clone());
            out.push(Function { start, end, name });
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
            how: How::Address,
            from: s.address,
        })
    }));
    out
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
        if r.how == How::Address && !self.recorded.contains_key(&at) && !self.may_start(at) {
            return None;
        }
        let start = self.recorded.remove(&at).unwrap_or_default();
        self.starts.insert(at, start);
        Some(at)
    }

    /// Whether the code at `at` may be a function's start, by what is before
    /// it: aligned, and after padding or the end of another. (An address
    /// alone can be a jump table's, or a constant.)
    fn may_start(&self, at: u64) -> bool {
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
                at.is_multiple_of(16)
                    && at
                        .checked_sub(1)
                        .and_then(|b| self.image.bytes_at(b, 1))
                        .is_some_and(|b| matches!(b, [0xCC | 0x90 | 0xC3 | 0]))
            }
            _ => true,
        }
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
        let Some(code) = self.image.bytes_at(start, end - start) else {
            return end;
        };
        let mut len = code.len();
        match self.arch {
            Arch::X64 | Arch::X86 => {
                // (Zeros are padding only by the paragraph: a few can be an
                // instruction's.)
                let zeros = code.iter().rev().take_while(|&&b| b == 0).count();
                if zeros >= 16 {
                    len = (len - zeros).next_multiple_of(16).min(len);
                }
                while len > 1 && matches!(code[len - 1], 0xCC | 0x90) {
                    len -= 1;
                }
            }
            Arch::Arm64 => {
                const NOP: [u8; 4] = 0xD503_201Fu32.to_le_bytes();
                while len > 4
                    && len % 4 == 0
                    && (code[len - 4..len] == NOP || code[len - 4..len] == [0; 4])
                {
                    len -= 4;
                }
            }
            _ => {}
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
        turbonop_par::map_balanced(&pieces, 16, |&(start, code)| {
            let mut refs: Vec<CodeRef> = Vec::new();
            turbonop_xref::scan_with(
                this.arch,
                this.mode,
                code,
                start,
                image_base,
                this.bias,
                &Memory::NONE,
                &mut refs,
            );
            refs.iter()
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
        })
        .into_iter()
        .flatten()
        .collect()
    }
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
    if let Some(m) = image.wasm() {
        let code_at = m
            .sections()
            .iter()
            .find(|s| s.id == turbonop_wasm::SECTION_CODE)
            .map_or(0, |s| s.contents_offset);
        for f in m.functions() {
            if let Some((at, body)) = m.body(&f)
                && let Some(start) = at.checked_sub(code_at)
            {
                out.push((start, Some(start + body.len() as u64)));
            }
        }
    }
    out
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
