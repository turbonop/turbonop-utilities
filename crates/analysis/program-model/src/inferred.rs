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

use std::collections::{BTreeMap, BTreeSet};

use turbonop_image::{AnyImage, Arch, ExportTarget, ImageView, SymbolKind as ImageKind};
use turbonop_pe_image::exception::{Arm64PackedUnwind, Arm64Xdata, RuntimeFunction};
use turbonop_xref::{CodeRef, Memory, Via};

use crate::Section;
use crate::symbols::SymbolKind;

mod bytes;

use bytes::{
    arm_branch_to, arm_padding, before_zeros, ends_before_padding, goes_no_further, x86_padding,
};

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
    /// Whether it goes there as to T32 code, if it's 32-bit ARM's and says.
    pub t32: Option<bool>,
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
            for start in search.starts.keys().copied().collect::<Vec<u64>>() {
                search.settle(start, None);
            }
            references.extend(pointers_in_place(image, sections));
            let mut ranges: Vec<(u64, u64)> = covered.to_vec();
            // (What a call may yet say of how it's read, once none does.)
            let sure = search.starts.keys().filter(|&s| !search.unsure.contains(s));
            ranges.extend(sure.map(|&s| (s, search.end_of(s))));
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
    // functions, and code linked at its address, its jumps' tables: which
    // those are shows once the code is read.
    let mut pointers: Vec<Reference> = Vec::new();
    let into_functions = match image.pe() {
        Some(_) => image.arch() == Arch::X86,
        None => image.wasm().is_none() && image.holds_pointers_in_place(&image.pointer_slots()),
    };
    if into_functions {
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
        if references.is_empty() && !search.unsure.is_empty() {
            let unsure = std::mem::take(&mut search.unsure);
            let ranges: Vec<(u64, u64)> = unsure.iter().map(|&s| (s, search.end_of(s))).collect();
            references = search.scan(&ranges);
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
    if image.arch() == Arch::Arm && matches!(wanted, Wanted::All) {
        let found = starts.iter().map(|&start| {
            let end = search.trimmed(start, search.end_of(start));
            (start, end, search.is_t32(start))
        });
        image.settle_thumb(search.thumb.clone().with(found));
    }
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
        t32: odd(image, to),
    };
    let mut out: Vec<Reference> = image.entry().map(called).into_iter().collect();
    // (ELF's entry point has the bit if it is T32's, and only then.)
    if let (Arch::Arm, Some(elf), [entry]) = (image.arch(), image.elf(), &mut out[..]) {
        entry.t32 = Some(elf.header().entry & 1 != 0);
    }
    out.extend(image.tls_callbacks().into_iter().map(called));
    for list in image.initializers() {
        out.extend(list.entries.iter().map(|e| called(e.1)));
    }
    out.extend(image.pointer_slots().into_iter().filter_map(|s| {
        let to = s.target?;
        Some(Reference {
            to,
            how: How::Pointer,
            from: s.address,
            t32: odd(image, to),
        })
    }));
    out
}

/// Whether the code `address` points to is T32, if its low bit says so. (If
/// it isn't set, it may be the address of a part of a function.)
fn odd(image: &AnyImage<'_>, address: u64) -> Option<bool> {
    (image.arch() == Arch::Arm && address & 1 != 0).then_some(true)
}

/// The pointers in the data of an image linked at its address, which has no
/// relocations to say where they are: the words that are addresses.
fn pointers_in_place(image: &AnyImage<'_>, sections: &[Section]) -> Vec<Reference> {
    let width = image.arch().pointer_size().map_or(0, u64::from);
    // (A module's functions are all known.)
    if image.wasm().is_some() || !image.holds_pointers_in_place(&image.pointer_slots()) {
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
        t32: odd(image, to),
    })
    .collect()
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
    /// Which of 32-bit ARM's code is T32, as the image says; and which
    /// functions found are, by start.
    thumb: turbonop_image::ThumbCode,
    t32: BTreeMap<u64, bool>,
    /// Those of them, not read yet, whose code only looks so.
    unsure: BTreeSet<u64>,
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
            mode: turbonop_listing::disasm::code_mode(image),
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
            thumb: turbonop_image::ThumbCode::of(image),
            t32: BTreeMap::new(),
            unsure: BTreeSet::new(),
        }
    }

    /// Whether the function at `start` is T32 (of another architecture's:
    /// no).
    fn is_t32(&self, start: u64) -> bool {
        let found = self.t32.get(&start).copied();
        found.unwrap_or_else(|| self.thumb.at(start))
    }

    /// Settles which set 32-bit ARM's function found at `start` is of: as
    /// the image says; as it was reached, `said`; or as its code looks:
    /// nearly all of A32's instructions are unconditional, and say so in
    /// their upper four bits, where T32's have anything.
    fn settle(&mut self, start: u64, said: Option<bool>) {
        if self.arch != Arch::Arm {
            return;
        }
        let looks = || {
            if !start.is_multiple_of(4) {
                return Some(true);
            }
            // (Not to its end, where its constants are.)
            const LOOKED_AT: u64 = 64;
            let len = self.end_of(start).saturating_sub(start).min(LOOKED_AT);
            let code = self.image.bytes_at(start, len & !3)?;
            let top = if self.mode.arm_big_code { 0 } else { 3 };
            let words = code.as_chunks::<4>().0.iter().filter(|w| **w != [0; 4]);
            let of = words.clone().count();
            let always = words.filter(|w| w[top] >> 4 == 0xE).count();
            // (Some may be a table's, among A32's; T32's say it by chance: in
            // between, as most of the image's.)
            match (3 * always >= 2 * of, 5 * always <= of) {
                _ if of == 0 => None,
                (true, _) => Some(false),
                (_, true) => Some(true),
                _ => Some(self.thumb.at(start)),
            }
        };
        let known = self.thumb.known(start).or(said);
        if let Some(t32) = known.or_else(looks) {
            self.t32.insert(start, t32);
        }
        if known.is_some() {
            self.unsure.remove(&start);
        } else {
            self.unsure.insert(start);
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
        let mut tables = tables(self.image);
        if self.arch == Arch::Arm64 && self.image.pe().is_some() {
            tables.sort_unstable();
            for i in 0..tables.len() {
                let after = i.checked_sub(1).and_then(|i| tables[i].1).unwrap_or(0);
                let before = tables.get(i + 1).map_or(u64::MAX, |t| t.0);
                if let (at, Some(end)) = tables[i] {
                    let (start, end) = self.unwrapped(at, end, after, before);
                    tables[i] = (start, Some(end));
                }
            }
        }
        for (at, end) in tables {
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

    /// The function whose code from `at` to `end` unwind data covers, on
    /// ARM64: that is only a part of one that has what needs no frame before
    /// it, whose branch goes past the frame's code, to what both end with
    /// (`tbz w1, #0, done`, the frame's code, `done: ret`). It is after
    /// `after`, and before `before`.
    fn unwrapped(&self, at: u64, end: u64, after: u64, before: u64) -> (u64, u64) {
        /// The most instructions before the frame's code, and after it.
        const MOST: u64 = 64;
        let decoded = |at: u64| {
            let code = self.image.bytes_at(at, 4)?;
            // (A `nop` is padding.)
            (code != [0x1F, 0x20, 0x03, 0xD5])
                .then(|| turbonop_isa_code::decode_in(self.arch, self.mode, code, at))?
        };
        let (mut start, mut farthest) = (at, 0);
        while at - start < 4 * MOST
            && let Some(back) = start.checked_sub(4).filter(|&b| b >= after)
            && let Some(i) = decoded(back)
            && i.flow.falls_through()
        {
            if i.flow == turbonop_isa_code::Flow::Branch {
                farthest = farthest.max(i.target.unwrap_or(0));
            }
            start = back;
        }
        if farthest <= at || farthest >= end.saturating_add(4 * MOST).min(before) {
            return (at, end);
        }
        // (To the end of what the branch goes to.)
        let mut whole = end;
        while whole <= farthest
            || decoded(whole.saturating_sub(4)).is_some_and(|i| i.flow.falls_through())
        {
            if whole >= before || whole - end >= 8 * MOST {
                return (start, end);
            }
            whole += 4;
        }
        (start, whole)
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
    /// found before: to be read now, if it's sure how.
    fn accept(&mut self, r: &Reference) -> Option<u64> {
        let at = self.uncovered(r.to)?;
        if self.starts.contains_key(&at) {
            if r.t32.is_none() || !self.unsure.contains(&at) {
                return None;
            }
            self.settle(at, r.t32);
            return Some(at);
        }
        // The function it is in, if it is in one: recorded, that is the
        // function's own; else the function may end before.
        if let Some((&start, _)) = self.starts.range(..at).next_back() {
            let end = self.end_of(start);
            if at < end {
                let recorded = self.starts.get(&start).is_some_and(|s| s.end.is_some());
                let own = r.how == How::Jump && (start..end).contains(&r.from);
                // (Nor does code go on into another function: data among the
                // code, read as code, seems to jump anywhere.)
                let into = r.how == How::Jump
                    && matches!(self.arch, Arch::X64 | Arch::X86)
                    && !self.recorded.contains_key(&at)
                    && self
                        .image
                        .bytes_at(start, at - start)
                        .is_some_and(|before| !goes_no_further(before));
                if recorded || own || into {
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
        if !self.recorded.contains_key(&at) && self.is_no_code(at) {
            return None;
        }
        let start = self.recorded.remove(&at).unwrap_or_default();
        self.starts.insert(at, start);
        self.settle(at, r.t32);
        (!self.unsure.contains(&at)).then_some(at)
    }

    /// Whether x86's code at `at` is none: padding, or a jump table of a PE
    /// image's x64 code, whose entries are the RVAs of places in the function
    /// before it.
    fn is_no_code(&self, at: u64) -> bool {
        if !matches!(self.arch, Arch::X64 | Arch::X86) {
            return false;
        }
        let Some(first) = self.image.bytes_at(at, 4).and_then(<[u8]>::first_chunk) else {
            return self.image.bytes_at(at, 1) == Some(&[0xCC]);
        };
        if first[0] == 0xCC {
            return true;
        }
        let entry = u64::from(u32::from_le_bytes(*first));
        self.arch == Arch::X64
            && self.image.pe().is_some()
            && entry < at
            && [&self.starts, &self.recorded]
                .iter()
                .filter_map(|m| m.range(..at).next_back())
                .map(|(&start, _)| start)
                .max()
                .is_some_and(|start| entry > start)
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
        // (Or after one whose end is recorded.)
        let ends = |m: &BTreeMap<u64, Start>| {
            let before = m.range(..at).next_back();
            before.is_some_and(|(_, s)| s.end == Some(at))
        };
        let aligned = at.is_multiple_of(16) || how == How::Pointer;
        if aligned && (ends(&self.starts) || ends(&self.recorded)) {
            return true;
        }
        match self.arch {
            Arch::X64 | Arch::X86 => {
                let before = at.checked_sub(6).and_then(|b| self.image.bytes_at(b, 6));
                aligned
                    && before.is_some_and(|b| match b {
                        [.., 0xCC | 0x90 | 0xC3 | 0] => true,
                        // (A delay-loaded import's thunk, after another's jump.)
                        _ => how == How::Pointer && goes_no_further(b),
                    })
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
                    t32: None,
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
            // (A linker's import thunks, one right after another: `jmp [slot]`,
            // and nothing goes on past one.)
            if let [0xFF, 0x25, _, _, _, _, 0xFF, 0x25, _, _, _, _, ..] = code {
                out.push(Reference {
                    to: start + 6,
                    how: How::Call,
                    from: u64::MAX,
                    t32: None,
                });
                continue;
            }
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
                        t32: None,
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
            Arch::Arm => {
                let t32 = self.is_t32(start);
                while let Some(n) = arm_padding(&code[..len], t32, self.mode.arm_big_code) {
                    len -= n;
                }
            }
            Arch::Mips | Arch::Mips64 => len = self.mips_code(code, start),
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

    /// Where the function code goes to at `to` starts: on 64-bit PowerPC, it
    /// may go to its local entry, past the two instructions that make the
    /// TOC's pointer from the function's address (`addis r2, r12, x`; `addi
    /// r2, r2, y`).
    fn global_entry(&self, to: u64) -> u64 {
        if self.arch != Arch::PowerPc64 {
            return to;
        }
        let word = |b: &[u8]| -> Option<u32> {
            let b = *b.first_chunk::<4>()?;
            Some(match self.mode.big {
                true => u32::from_be_bytes(b),
                false => u32::from_le_bytes(b),
            })
        };
        let makes_toc = |start: u64| {
            let code = self.image.bytes_at(start, 8)?;
            Some(word(code)? >> 16 == 0x3C4C && word(code.get(4..)?)? >> 16 == 0x3842)
        };
        match to.checked_sub(8) {
            Some(start) if makes_toc(start) == Some(true) => start,
            _ => to,
        }
    }

    /// How much of MIPS's code `code`, at `start`, is before the `nop`s it
    /// is padded with: a jump's delay slot is a `nop` like any other, and
    /// is the function's.
    fn mips_code(&self, code: &[u8], start: u64) -> usize {
        // (microMIPS's are of two sizes.)
        let whole = code.len() - code.len() % 4;
        let micromips = self.mode.mips_flags.is_some_and(|f| f & 0x0200_0000 != 0);
        if micromips {
            return code.len();
        }
        let nops = code[..whole]
            .rchunks_exact(4)
            .take_while(|w| *w == [0; 4])
            .count();
        let len = whole - 4 * nops;
        let Some(last) = len.checked_sub(4).filter(|_| nops > 0) else {
            return code.len();
        };
        let at = start.saturating_add(last as u64);
        let jumps = turbonop_isa_code::decode_in(self.arch, self.mode, &code[last..len], at)
            .is_some_and(|i| i.flow != turbonop_isa_code::Flow::Next);
        len + 4 * usize::from(jumps)
    }

    /// What the code in `ranges` refers to in code no symbol covers, but
    /// for what was read before.
    fn scan(&mut self, ranges: &[(u64, u64)]) -> Vec<Reference> {
        if self.image.wasm().is_some() {
            return Vec::new();
        }
        // (And whether each is T32.)
        let mut pieces: Vec<(u64, &'d [u8], bool)> = Vec::new();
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
                // (A long run of code, by parts: what symbols cover is one.)
                const PART: usize = 1 << 16;
                let t32 = self.is_t32(start);
                for (i, part) in code.chunks(PART).enumerate() {
                    pieces.push((start + (i * PART) as u64, part, t32));
                }
            }
        }
        let this = &*self;
        let image_base = this.image.pe().map(|_| 0);
        let found = turbonop_par::map_balanced(&pieces, 16, |&(start, code, t32)| {
            let mut refs: Vec<CodeRef> = Vec::new();
            let read = turbonop_xref::scan_with(
                this.arch,
                this.mode,
                code,
                start | u64::from(t32),
                image_base,
                this.bias,
                &Memory::NONE,
                &mut refs,
            );
            let refs = refs
                .iter()
                // (A call of what follows it is how code finds where it is.)
                .filter(|r| r.via != Via::Call || r.to <= r.from || r.to - r.from > 8)
                .filter_map(|r| {
                    let how = match r.via {
                        Via::Call => How::Call,
                        Via::Jump => How::Jump,
                        Via::AddressOf => How::Address,
                        _ => return None,
                    };
                    let to = this.uncovered(this.global_entry(r.to))?;
                    let t32 = match how {
                        How::Call | How::Jump if this.arch == Arch::Arm => {
                            let at = r.from.wrapping_sub(start) as usize;
                            let code = code.get(at..).unwrap_or_default();
                            arm_branch_to(code, t32, this.mode.arm_big_code)
                        }
                        _ => odd(this.image, r.to),
                    };
                    Some(Reference {
                        to,
                        how,
                        from: r.from,
                        t32,
                    })
                })
                .collect::<Vec<Reference>>();
            (read, refs)
        });
        // (As far as it was read: what is past data among the code is read
        // when something refers to it.)
        for (&(start, ..), (read, _)) in pieces.iter().zip(&found) {
            self.scanned.insert(start, *read);
        }
        let found: Vec<Reference> = found.into_iter().flat_map(|f| f.1).collect();
        let jumps = found.iter().filter(|r| r.how == How::Jump);
        self.jumps.extend(jumps.map(|r| (r.from, r.to)));
        found
    }
}

/// The functions the image's tables describe: each one's start, and its end
/// if the table says.
pub(crate) fn tables(image: &AnyImage<'_>) -> Vec<(u64, Option<u64>)> {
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
