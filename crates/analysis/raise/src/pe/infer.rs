//! Tiers B and C (docs/raising-images.md): an image raised without a FIXUP
//! stream, its references inferred in the stream's form, each saying how
//! it was found and how sure it is.
//!
//! - **Tier B** has the PDB: its section contributions are the pieces, and
//!   its symbols name what a value lands in.
//! - **Tier C** has the image alone: code is cut into pieces at the
//!   functions `.pdata`, the exports, the entry point, and the guard CF
//!   and SafeSEH tables give, and the direct calls' targets (x86, which
//!   has no `.pdata`: in the code reached from those along the flow of
//!   control); data is cut only where the format's tables start and end.
//!
//! The sites come from:
//!
//! - the base relocations: every absolute address's site, for certain;
//! - decoded code: x64's RIP-relative operands and branches, x86's
//!   branches and thread-locals' offsets, ARM64's
//!   branches, `ADR`s, and `ADRP`s with the instructions that complete
//!   them, each leaving its piece (within a piece, a branch is to a
//!   label, as for objects);
//! - MSVC's x64 switch tables: `[base + index*4 + table]` with `base` the
//!   image's own address, and the table's entries; x86's, in code after
//!   the jump (their entries have base relocations), kept as data;
//! - the tables the format defines: `.pdata`, unwind information and the
//!   exception-handling tables its handler names (SEH scope tables, FH3,
//!   FH4), imports and delay-load imports; and the raise's own (exports,
//!   resources, the debug directory, the guard tables).
//!
//! Each record's target is chosen: where a value lands at the boundary of
//! two pieces (the end of one, the start of the next), it is one of two.
//! What can't be found (an RVA in data that no table defines) isn't: data
//! keeps its place (it is pinned), and so does whatever such a value might
//! name.
//!
//! [`score`] compares the inference with tier A's references, where the
//! image has a FIXUP stream.

use alloc::borrow::Cow;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use turbonop_coff::Machine;
use turbonop_coff::relocation::{amd64, arm64, i386};
use turbonop_coff::section_characteristics as scn;
use turbonop_core::Rva;
use turbonop_pdb::fixup::Fixup;
use turbonop_pe_image::eh_tables::{
    EhReference, Fh3Tables, Fh4CatchHandler, Fh4FuncInfo, Fh4IpToState, Fh4Segment, Fh4Tables,
    Fh4TryBlock, Fh4UnwindEntry, ScopeTable, encode_fh3_records,
};
use turbonop_pe_image::relocation::base_relocation_type;
use turbonop_pe_image::{ImageFile, directory, model};

use super::debug::{Contribution, Debug, DebugSymbol, DebugSymbolKind};
use super::raise::{
    GUARD_TABLES, Hints, Layout, arm64_reached, literal_loads, raise_with, references_with, refuse,
    stride_of,
};
use super::{ImageReference, OutputContents};
use crate::error::{ImageProblem, RaiseError, Unsupported};
use crate::module::Module;

/// Which tier an image is raised in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Tier {
    /// The image and its PDB, without a FIXUP stream.
    B,
    /// The image alone.
    C,
}

/// How sure an inferred reference is of what it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Confidence {
    /// Certain: the format or the decoder says the field is an address,
    /// and what it holds is in one piece.
    Certain,
    /// The field is an address, but its value is where `n` pieces meet
    /// (one's end, the next's start): one of them was chosen.
    OneOf(u32),
    /// Likely: the field was found by a pattern (a switch table, an
    /// `ADRP` completed across a branch, code in bytes no contribution
    /// covers), not by the format.
    Likely,
}

/// Where an inferred reference's site was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Source {
    /// A base relocation: an absolute address.
    BaseRelocation,
    /// A decoded PC-relative operand or branch leaving its piece.
    Operand,
    /// A decoded operand relative to a register holding the image's
    /// address (x64's `[base + index*4 + table]`).
    ImageBaseOperand,
    /// A switch table's entry.
    SwitchTable,
    /// A jump table's entry: a case's distance from the table, LLVM's
    /// (found from the code that reads it, bounded).
    JumpTable,
    /// A `.pdata` entry's field.
    RuntimeFunction,
    /// Unwind information's field: a chained entry, a handler.
    Unwind,
    /// An exception-handling table's field: a scope table's, FH3's, FH4's.
    ExceptionTable,
    /// The import directory's, its lookup tables', or the IAT's.
    Import,
    /// The delay-load import directory's or its name table's.
    DelayImport,
    /// A guard table's entry.
    GuardTable,
    /// RTTI's and C++ throw information's image-relative fields, found by
    /// their shape: complete object locators (whose last field is their
    /// own RVA), class hierarchies, base classes, catchable types, and
    /// throw information.
    Rtti,
    /// A thread-local's offset in the TLS template, in code that reads
    /// the thread's block (`_tls_index`, then x64's `gs:[58h]` or ARM64's
    /// `[x18, #58h]`): a `SECREL` field.
    ThreadLocal,
}

impl Source {
    /// Its name, for reports.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Source::BaseRelocation => "base relocation",
            Source::Operand => "PC-relative operand",
            Source::ImageBaseOperand => "image-base operand",
            Source::SwitchTable => "switch table",
            Source::JumpTable => "jump table",
            Source::RuntimeFunction => ".pdata",
            Source::Unwind => "unwind information",
            Source::ExceptionTable => "EH table",
            Source::Import => "imports",
            Source::DelayImport => "delay-load imports",
            Source::GuardTable => "guard tables",
            Source::Rtti => "RTTI and throw information",
            Source::ThreadLocal => "thread-local offset",
        }
    }
}

/// One inferred reference: a record in the FIXUP stream's form, how sure
/// it is, and where it was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Inferred {
    /// The record: its type, site, and target (its flags are 0).
    pub record: Fixup,
    /// How sure.
    pub confidence: Confidence,
    /// Where it was found.
    pub source: Source,
}

/// A jump table found from the code that reads it: the jump, the table,
/// and how many entries it has (each a [`Source::JumpTable`] record).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct JumpTable {
    /// The indirect jump's RVA.
    pub jump: u32,
    /// The table's RVA.
    pub table: u32,
    /// Its entries, 4 bytes each.
    pub entries: u32,
}

/// What [`infer`] gives: the tier, what the raise reads in place of a PDB
/// (tier B's own, without its FIXUP stream; tier C's made from the image),
/// and the inferred references.
#[derive(Clone, Debug)]
pub struct Inference<'data> {
    /// The tier.
    pub tier: Tier,
    /// The pieces, modules, and symbols the raise takes.
    pub debug: Debug<'data>,
    /// The inferred references, sorted by site, their fields apart.
    pub inferred: Vec<Inferred>,
    /// Spans of code known to be data (switch tables and their index
    /// tables), sorted, apart.
    pub data: Vec<(u32, u32)>,
    /// Candidates dropped because their fields overlapped another's.
    pub dropped: u32,
    /// x64 short branches leaving their piece: no record can say them, so
    /// their pieces stay data.
    pub short_branches: u32,
    /// Handlers' tables that didn't read (their functions' unwind
    /// information names a handler whose data couldn't be followed: one not
    /// known here, or tables that didn't decode).
    pub unread_tables: u32,
    /// The jump tables found, each entry a record, by the jump's RVA
    /// (sorted): their jumps' targets are known.
    pub jump_tables: Vec<JumpTable>,
    /// The RVAs (sorted) of code pieces kept as data whatever they hold:
    /// pieces that layer 3 couldn't raise to functions
    /// ([`raise_for_moving`](super::raise_for_moving)). Empty from
    /// [`infer`].
    pub as_data: Vec<u32>,
}

impl Inference<'_> {
    /// The records, for the raise.
    #[must_use]
    pub fn records(&self) -> Vec<Fixup> {
        self.inferred.iter().map(|i| i.record).collect()
    }

    /// The sites of the records that aren't certain, sorted.
    fn uncertain(&self) -> Vec<u32> {
        self.inferred
            .iter()
            .filter(|i| i.confidence != Confidence::Certain)
            .map(|i| i.record.site)
            .collect()
    }
}

/// The references of the image `data` inferred: tier B with its PDB's
/// `debug` (whose FIXUP stream, if it has one, is ignored), tier C without.
///
/// # Errors
///
/// [`RaiseError`]: the image doesn't read; it is one the raise refuses
/// ([`Unsupported`]); or its base relocations point outside it.
pub fn infer<'data>(
    data: &'data [u8],
    debug: Option<&Debug<'data>>,
) -> Result<Inference<'data>, RaiseError> {
    let file = ImageFile::parse(data)?;
    let image = model::Image::parse(data)?;
    let machine = Machine(image.headers.machine);
    if machine != Machine::AMD64 && machine != Machine::ARM64 && machine != Machine::I386 {
        return Err(RaiseError::Unsupported(Unsupported::Machine(machine)));
    }
    if let Some(d) = debug
        && d.machine != 0
        && d.machine != machine.0
    {
        return Err(RaiseError::Unsupported(Unsupported::DebugMachine(Machine(
            d.machine,
        ))));
    }
    refuse(&file, &image)?;
    let (tier, debug) = match debug {
        Some(d) => {
            // `.pdata` is one piece, as link.exe's PDBs have it (no
            // contribution there): lowering sorts it whole, where pieces of
            // code may go past one that keeps its place. (turbonop-link
            // records each object's.)
            let mut d = Debug {
                fixups: None,
                ..d.clone()
            };
            if let Some(e) = file.data_directory(directory::EXCEPTION)
                && e.size.get() != 0
            {
                let (start, end) = (
                    e.virtual_address.get(),
                    e.virtual_address.get().saturating_add(e.size.get()),
                );
                d.contributions.retain(|c| {
                    let rva = usize::from(c.section)
                        .checked_sub(1)
                        .and_then(|k| image.sections.get(k))
                        .map(|s| s.virtual_address.wrapping_add(c.offset));
                    !rva.is_some_and(|rva| start <= rva && rva < end)
                });
            }
            split_code(&file, &image, machine, &mut d);
            (Tier::B, d)
        }
        None => (Tier::C, made(&file, &image, machine)),
    };
    let layout = Layout::new(&image, &file, &debug, None)?;
    let symbols: Vec<u32> = {
        let mut v: Vec<u32> = debug
            .symbols
            .iter()
            .filter_map(|s| symbol_rva(&image, s))
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    };
    let cx = Context {
        file: &file,
        machine,
        layout: &layout,
        symbols: &symbols,
        tier,
        base: image.headers.image_base,
        names: names(&file, &image, &debug, machine),
        tls: file.tls().and_then(|t| {
            let rva = |va: turbonop_core::Va| {
                va.get()
                    .checked_sub(image.headers.image_base)
                    .and_then(|r| u32::try_from(r).ok())
            };
            // (Its raw data, as a section offset's value counts it: a
            // thread-local in the zero fill after is no section's.)
            let (start, end) = (rva(t.start_of_raw_data)?, rva(t.end_of_raw_data)?);
            Some(Tls {
                index: rva(t.address_of_index)?,
                start,
                size: end.checked_sub(start)?,
            })
        }),
    };
    let mut found = Vec::new();
    cx.base_relocations(&mut found)?;
    let mut unread_tables = 0;
    cx.runtime_functions(&mut found, &mut unread_tables);
    cx.imports(&mut found);
    cx.guard_tables(&mut found);
    cx.rtti(&mut found);
    let (code, spans, short_branches, mut jump_tables) = cx.code();
    // (An operand naming the inside of a table lowering sorts is data
    // decoded as code: dropped, so that its piece is kept as data.)
    let sorted = cx.sorted_tables();
    let mut dropped = 0;
    found.extend(code.into_iter().filter(|i| {
        let inside = sorted
            .iter()
            .any(|&(start, end)| i.record.target > start && i.record.target < end);
        dropped += u32::from(inside);
        !inside
    }));

    // Sorted by site; where fields overlap, the first found (the more
    // certain source) is kept.
    found.sort_by_key(|i| (i.record.site, i.source));
    let mut inferred: Vec<Inferred> = Vec::with_capacity(found.len());
    for i in found {
        let width = width(machine, i.record.kind);
        if let Some(last) = inferred.last()
            && i.record.site < last.record.site + width_of(machine, last)
        {
            if last.record.site != i.record.site || last.record.kind != i.record.kind {
                dropped += 1;
            }
            continue;
        }
        if width == 0 {
            dropped += 1;
            continue;
        }
        inferred.push(i);
    }
    // A jump table some of whose entries gave way to another record isn't
    // known whole: its jump's targets aren't known.
    jump_tables.retain(|t| {
        (0..t.entries).all(|e| {
            let site = t.table + 4 * e;
            inferred
                .binary_search_by_key(&site, |i| i.record.site)
                .is_ok_and(|k| inferred[k].source == Source::JumpTable)
        })
    });
    // ARM64's range-extension thunks: where the image's code has the
    // rooms its linker leaves for them, found as tier A finds them, a
    // branch through a thunk names the thunk's target, and the rooms'
    // thunks are no records' (lowering makes them again).
    if machine == Machine::ARM64 {
        let records: Vec<Fixup> = inferred.iter().map(|i| i.record).collect();
        let rooms = Layout::new(&image, &file, &debug, Some(&records))?.rooms;
        if !rooms.spans.is_empty() {
            inferred.retain(|i| !rooms.holds(i.record.site));
            for i in &mut inferred {
                if let Some(&to) = rooms.through.get(&i.record.site)
                    && let Some((target, c)) = cx.entry_of(to)
                {
                    i.record.target = target;
                    i.confidence = i.confidence.max(c);
                }
            }
        }
    }
    Ok(Inference {
        tier,
        debug,
        inferred,
        data: spans,
        dropped,
        short_branches,
        unread_tables,
        jump_tables,
        as_data: Vec::new(),
    })
}

/// The image `data` raised from `inference` (tier B or C): as tier A, from
/// the inferred records, each not certain (its [`Confidence`]) marked as
/// inferred; a code piece that doesn't raise as code is
/// kept as data.
///
/// # Errors
///
/// As [`raise`](super::raise).
pub fn raise_inferred<'data>(
    data: &'data [u8],
    inference: &Inference<'data>,
) -> Result<Module<'data>, RaiseError> {
    let records = inference.records();
    let uncertain = inference.uncertain();
    raise_with(
        data,
        &inference.debug,
        &records,
        &Hints {
            inferred: &uncertain,
            data: &inference.data,
            lenient: true,
            as_data: &inference.as_data,
        },
    )
}

/// The references the raise of `data` from `inference` finds (its records'
/// and the tables'), before any module is made.
///
/// # Errors
///
/// As [`raise`](super::raise).
pub fn inferred_references<'data>(
    data: &'data [u8],
    inference: &Inference<'data>,
) -> Result<Vec<ImageReference>, RaiseError> {
    let records = inference.records();
    let uncertain = inference.uncertain();
    references_with(
        data,
        &inference.debug,
        &records,
        &Hints {
            inferred: &uncertain,
            data: &inference.data,
            lenient: true,
            as_data: &inference.as_data,
        },
    )
}

/// The RVA of a PDB symbol, if it has one.
fn symbol_rva(image: &model::Image<'_>, s: &DebugSymbol<'_>) -> Option<u32> {
    let k = usize::from(s.section).checked_sub(1)?;
    Some(
        image
            .sections
            .get(k)?
            .virtual_address
            .wrapping_add(s.offset),
    )
}

/// A record type's field size; 0 for a type no record here has.
fn width(machine: Machine, kind: u16) -> u32 {
    if machine == Machine::I386 {
        match kind {
            i386::DIR32 | i386::DIR32NB | i386::REL32 | i386::SECREL => 4,
            _ => 0,
        }
    } else if machine == Machine::AMD64 {
        match kind {
            amd64::ADDR64 => 8,
            amd64::ADDR32
            | amd64::ADDR32NB
            | amd64::REL32
            | amd64::REL32_1
            | amd64::REL32_2
            | amd64::REL32_3
            | amd64::REL32_4
            | amd64::REL32_5
            | amd64::SECREL => 4,
            _ => 0,
        }
    } else {
        match kind {
            arm64::ADDR64 => 8,
            arm64::ADDR32
            | arm64::ADDR32NB
            | arm64::BRANCH26
            | arm64::BRANCH19
            | arm64::BRANCH14
            | arm64::PAGEBASE_REL21
            | arm64::REL21
            | arm64::PAGEOFFSET_12A
            | arm64::PAGEOFFSET_12L
            | arm64::SECREL_LOW12A
            | arm64::SECREL_HIGH12A
            | arm64::SECREL_LOW12L => 4,
            _ => 0,
        }
    }
}

fn width_of(machine: Machine, i: &Inferred) -> u32 {
    width(machine, i.record.kind).max(1)
}

/// The image-relative type of the machine.
fn addr32nb(machine: Machine) -> u16 {
    if machine == Machine::I386 {
        i386::DIR32NB
    } else if machine == Machine::AMD64 {
        amd64::ADDR32NB
    } else {
        arm64::ADDR32NB
    }
}

/// Alignment characteristics for a piece at `rva`: as much as its place
/// bears out, up to 16 bytes.
fn alignment_at(rva: u32) -> u32 {
    let log = rva.trailing_zeros().min(4);
    (log + 1) << 20
}

/// The functions `.pdata` gives (x64 and ARM64; x86 has none): each one's
/// end by its start, a part of a function (x64's chained unwind
/// information, ARM64's packed unwind data for a fragment, or unwind data
/// with no prolog) that abuts the function before it counted in that
/// function.
fn pdata_functions(
    file: &ImageFile<'_>,
    image: &model::Image<'_>,
    machine: Machine,
) -> BTreeMap<u32, u32> {
    let dir = |index: usize| image.directories.get(index).copied().unwrap_or_default();
    let read32 = |rva: u32| -> Option<u32> {
        let b = file.bytes_at_rva(Rva(rva), 4).ok()?;
        Some(u32::from_le_bytes(b.try_into().ok()?))
    };
    let mut ends: BTreeMap<u32, u32> = BTreeMap::new();
    let exception = dir(directory::EXCEPTION);
    let stride = if machine == Machine::ARM64 { 8 } else { 12 };
    // (x86 has no `.pdata`.)
    if exception.address != 0 && machine != Machine::I386 {
        let mut entries: Vec<(u32, u32, bool)> = Vec::new();
        for i in 0..exception.size / stride {
            let at = exception.address + i * stride;
            let Some(begin) = read32(at) else { break };
            let end = if machine == Machine::ARM64 {
                let Some(w) = read32(at + 4) else { break };
                let length = if w & 3 == 0 {
                    read32(w).map_or(0, |x| (x & 0x3_FFFF) * 4)
                } else {
                    ((w >> 2) & 0x7FF) * 4
                };
                begin + length
            } else {
                let Some(end) = read32(at + 4) else { break };
                end
            };
            // (A part of a function: x64's chained unwind information,
            // ARM64's packed unwind data for a fragment.)
            let part = if machine == Machine::ARM64 {
                read32(at + 4).is_some_and(|w| match w & 3 {
                    2 => true,
                    0 => arm64_no_prolog(file, w),
                    _ => false,
                })
            } else {
                read32(at + 8)
                    .and_then(|u| file.bytes_at_rva(Rva(u), 1).ok())
                    .is_some_and(|b| (b[0] >> 3) & 4 != 0)
            };
            if end > begin {
                entries.push((begin, end, part));
            }
        }
        entries.sort_unstable();
        // A part that abuts the function before it is of that function.
        for (begin, end, part) in entries {
            match ends.last_key_value() {
                Some((&b, &e)) if e == begin && part => {
                    ends.insert(b, end);
                }
                _ => {
                    ends.insert(begin, end);
                }
            }
        }
    }
    ends
}

/// The pieces that the code `bytes` (the code section's held bytes, at
/// `va`) from `from` to `to` is cut into at `starts` (sorted; those
/// outside are ignored): each from its start up to the next, or to its
/// `.pdata` end (`ends`) where only the code's fill (`0xCC`; ARM64's 0,
/// after its range-extension thunks) follows it. As `(start, end)`.
fn cut_code(
    bytes: &[u8],
    va: u32,
    (from, to): (u32, u32),
    starts: &BTreeSet<u32>,
    ends: &BTreeMap<u32, u32>,
    machine: Machine,
) -> Vec<(u32, u32)> {
    let fill = if machine == Machine::ARM64 { 0 } else { 0xCC };
    let mut here: Vec<u32> = starts.range(from..to).copied().collect();
    if here.first() != Some(&from) {
        here.insert(0, from);
    }
    let at = |rva: u32| (rva - va) as usize;
    let mut out = Vec::with_capacity(here.len());
    for (i, &start) in here.iter().enumerate() {
        let next = here.get(i + 1).copied().unwrap_or(to);
        // (Up to its `.pdata` end, where only fill follows, or ARM64's
        // room for range-extension thunks: thunks, then zeros.)
        let after = |e: u32| {
            let Some(bytes) = bytes.get(at(e)..at(next)) else {
                return false;
            };
            let thunks = if machine == Machine::ARM64 {
                bytes
                    .as_chunks::<{ super::thunks::THUNK as usize }>()
                    .0
                    .iter()
                    .enumerate()
                    .take_while(|&(i, slot)| {
                        let at = e.saturating_add(
                            super::thunks::THUNK.saturating_mul(u32::try_from(i).unwrap_or(0)),
                        );
                        super::thunks::thunk_target(at, slot).is_some()
                    })
                    .count()
            } else {
                0
            };
            bytes[thunks * super::thunks::THUNK as usize..]
                .iter()
                .all(|&b| b == fill)
        };
        let end = match ends.get(&start) {
            Some(&e) if e > start && e < next && after(e) => e,
            _ => next,
        };
        out.push((start, end));
    }
    out
}

/// Tier B's pieces of code cut as finely as tier C's, and at the PDB's
/// functions too: a linker may list a run of one object's sections of code
/// as one contribution (link.exe does), and a piece is pinned whole, so a
/// word that pins one function in tier C would pin the whole run in tier B.
/// Each contribution of code is cut where a function starts inside it: a
/// function `.pdata` gives, one the format lists ([`listed_functions`]),
/// and the PDB's procedures and publics marked as functions; each piece up
/// to its `.pdata` end where only fill follows ([`cut_code`]), as tier C
/// cuts (docs/raising-images.md, *Tier B from tier C*). (Tier C's cuts at
/// the targets of direct calls aren't taken: the PDB names those
/// functions.)
fn split_code(file: &ImageFile<'_>, image: &model::Image<'_>, machine: Machine, d: &mut Debug<'_>) {
    let mut ends = pdata_functions(file, image, machine);
    let mut starts: BTreeSet<u32> = ends.keys().copied().collect();
    starts.extend(listed_functions(file, image));
    // (Each procedure's code: no cut inside it, where the PDB says it's
    // one function's, but at its start; nor inside the code a module's
    // lines subsection covers.)
    let mut procedures = Vec::new();
    for s in &d.symbols {
        let function = match s.kind {
            DebugSymbolKind::Procedure { len, .. } => {
                if let Some(rva) = symbol_rva(image, s) {
                    procedures.push((rva, rva.saturating_add(len)));
                }
                true
            }
            DebugSymbolKind::Public { flags } => flags & 2 != 0,
            DebugSymbolKind::Data { .. } => false,
        };
        if function && let Some(rva) = symbol_rva(image, s) {
            starts.insert(rva);
        }
    }
    // (And each lines subsection's code: the PDB's rewrite keeps it one
    // function's, its first piece first.)
    for &(section, offset, size) in &d.lines {
        if let Some(s) = usize::from(section)
            .checked_sub(1)
            .and_then(|k| image.sections.get(k))
        {
            let rva = s.virtual_address.wrapping_add(offset);
            procedures.push((rva, rva.saturating_add(size)));
        }
    }
    procedures.sort_unstable();
    // (The spans merged: a start inside one isn't a cut.)
    let mut spans: Vec<(u32, u32)> = Vec::with_capacity(procedures.len());
    for (from, to) in procedures {
        match spans.last_mut() {
            Some(last) if from < last.1 => last.1 = last.1.max(to),
            _ => spans.push((from, to)),
        }
    }
    let inside = |rva: u32| {
        let k = spans.partition_point(|s| s.0 <= rva);
        k.checked_sub(1)
            .is_some_and(|k| spans[k].0 != rva && rva < spans[k].1)
    };
    starts.retain(|&rva| !inside(rva));
    // (Nor a piece's end before the fill after it, where the procedure
    // goes on.)
    ends.retain(|_, &mut end| !inside(end));
    let mut out = Vec::with_capacity(d.contributions.len() + starts.len());
    for c in &d.contributions {
        let section = usize::from(c.section)
            .checked_sub(1)
            .and_then(|k| image.sections.get(k));
        let Some(section) = section
            .filter(|s| s.characteristics & (scn::CNT_CODE | scn::MEM_EXECUTE) != 0 && c.size != 0)
        else {
            out.push(*c);
            continue;
        };
        let va = section.virtual_address;
        let from = va.wrapping_add(c.offset);
        let to = from.saturating_add(c.size);
        if starts
            .range(from.saturating_add(1)..to.max(from.saturating_add(1)))
            .next()
            .is_none()
        {
            out.push(*c);
            continue;
        }
        let mut pieces = cut_code(&section.data, va, (from, to), &starts, &ends, machine);
        // (What leads up to the first function, as an assembler's alignment
        // before its procedure, stays with it: the PDB's lines for the
        // contribution start where it does.)
        if !starts.contains(&from) && pieces.len() >= 2 {
            let second = pieces.remove(1);
            pieces[0].1 = second.1;
        }
        for (k, (start, end)) in pieces.into_iter().enumerate() {
            out.push(Contribution {
                offset: start - va,
                size: end - start,
                // (The first keeps the contribution's alignment; the others
                // take what their places bear out, as tier C's.)
                characteristics: if k == 0 {
                    c.characteristics
                } else {
                    c.characteristics & !0x00F0_0000 | alignment_at(start)
                },
                ..*c
            });
        }
    }
    d.contributions = out;
}

/// The functions the image's format lists: the entry point, the exports
/// (those with an RVA), the guard CF table's functions, and x86's SafeSEH
/// handlers.
fn listed_functions(file: &ImageFile<'_>, image: &model::Image<'_>) -> BTreeSet<u32> {
    let base = image.headers.image_base;
    let read32 = |rva: u32| -> Option<u32> {
        let b = file.bytes_at_rva(Rva(rva), 4).ok()?;
        Some(u32::from_le_bytes(b.try_into().ok()?))
    };
    let mut starts = BTreeSet::new();
    if image.headers.address_of_entry_point != 0 {
        starts.insert(image.headers.address_of_entry_point);
    }
    if let Some(exports) = file.exports() {
        for e in exports.iter() {
            if let turbonop_pe_image::exports::ExportTarget::Rva(rva) = e.target {
                starts.insert(rva.get());
            }
        }
    }
    if let Some(config) = file.load_config() {
        let stride = 4 + u32::try_from(config.guard_table_stride()).unwrap_or(0);
        if let (Some(va), Some(n)) = (
            config.get(turbonop_pe_image::load_config::field::GUARD_CF_FUNCTION_TABLE),
            config.get(turbonop_pe_image::load_config::field::GUARD_CF_FUNCTION_COUNT),
        ) && let Some(table) = va.checked_sub(base).and_then(|r| u32::try_from(r).ok())
            && va != 0
        {
            for i in 0..u32::try_from(n).unwrap_or(0).min(1 << 24) {
                let Some(rva) = read32(table + i * stride) else {
                    break;
                };
                starts.insert(rva);
            }
        }
        // x86's SafeSEH handlers: functions.
        if let (Some(va), Some(n)) = (
            config.get(turbonop_pe_image::load_config::field::SE_HANDLER_TABLE),
            config.get(turbonop_pe_image::load_config::field::SE_HANDLER_COUNT),
        ) && let Some(table) = va.checked_sub(base).and_then(|r| u32::try_from(r).ok())
            && va != 0
        {
            for i in 0..u32::try_from(n).unwrap_or(0).min(1 << 24) {
                let Some(rva) = read32(table + 4 * i) else {
                    break;
                };
                starts.insert(rva);
            }
        }
    }
    starts
}

/// Tier C's stand-in for a PDB: the pieces made from the image, one
/// module, and the exports' names as publics.
#[allow(clippy::too_many_lines)]
fn made<'data>(
    file: &ImageFile<'data>,
    image: &model::Image<'data>,
    machine: Machine,
) -> Debug<'data> {
    let dir = |index: usize| image.directories.get(index).copied().unwrap_or_default();
    let base = image.headers.image_base;
    // Functions' starts and, from `.pdata`, ends.
    let ends = pdata_functions(file, image, machine);
    let exception = dir(directory::EXCEPTION);
    let mut starts: BTreeSet<u32> = ends.keys().copied().collect();
    // What the functions `.pdata` gives call: functions too (a leaf
    // function has no `.pdata` entry).
    let functions: Vec<(u32, u32)> = ends.iter().map(|(&b, &e)| (b, e)).collect();
    let calls = turbonop_par::map_balanced(&functions, 64, |&(begin, end)| {
        let Ok(bytes) = file.bytes_at_rva(Rva(begin), end - begin) else {
            return Vec::new();
        };
        calls_from(bytes, begin, machine)
    });
    let code_range = |rva: u32| {
        image.sections.iter().any(|s| {
            s.characteristics & scn::MEM_EXECUTE != 0
                && s.virtual_address <= rva
                && rva < s.virtual_address + s.extent()
        })
    };
    for list in calls {
        for c in list {
            // (Not into a function `.pdata` gives, but its start.)
            let inside = ends
                .range(..=c)
                .next_back()
                .is_some_and(|(&b, &e)| b < c && c < e);
            if !inside && code_range(c) {
                starts.insert(c);
            }
        }
    }
    starts.extend(listed_functions(file, image));
    let mut symbols = Vec::new();
    let mut exported: Vec<(u32, &'data [u8])> = Vec::new();
    if let Some(exports) = file.exports() {
        for e in exports.iter() {
            if let turbonop_pe_image::exports::ExportTarget::Rva(rva) = e.target
                && let Some(name) = e.name
            {
                exported.push((rva.get(), name));
            }
        }
    }
    // x86, without `.pdata`: what the code reached from those calls is a
    // function too.
    if machine == Machine::I386 {
        let calls = x86_calls(file, image, &starts);
        starts.extend(calls.into_iter().filter(|&c| code_range(c)));
    }

    // Where data is cut: the directories' and the guard tables' bounds,
    // and the TLS template's.
    let mut cuts: BTreeSet<u32> = BTreeSet::new();
    for (index, d) in image.directories.iter().enumerate() {
        if d.address != 0 && index != directory::SECURITY {
            cuts.insert(d.address);
            cuts.insert(d.address.saturating_add(d.size));
        }
    }
    if let Some(config) = file.load_config() {
        let guard_stride = 4 + u32::try_from(config.guard_table_stride()).unwrap_or(0);
        for (table, count, which) in GUARD_TABLES {
            let stride = stride_of(which, guard_stride);
            if let (Some(va), Some(n)) = (config.get(table), config.get(count))
                && va != 0
                && let Some(rva) = va.checked_sub(base).and_then(|r| u32::try_from(r).ok())
            {
                cuts.insert(rva);
                let size = u32::try_from(n)
                    .ok()
                    .and_then(|n| n.checked_mul(stride))
                    .unwrap_or(0);
                cuts.insert(rva.saturating_add(size));
            }
        }
    }
    if let Some(t) = file.tls() {
        for va in [t.start_of_raw_data, t.end_of_raw_data] {
            if let Some(rva) = va
                .get()
                .checked_sub(base)
                .and_then(|r| u32::try_from(r).ok())
                && va.get() != 0
            {
                cuts.insert(rva);
            }
        }
    }
    let relocations = dir(directory::BASERELOC);

    let mut contributions = Vec::new();
    for (k, s) in image.sections.iter().enumerate() {
        let section = u16::try_from(k + 1).unwrap_or(u16::MAX);
        let va = s.virtual_address;
        let extent = s.extent();
        let held = u32::try_from(s.data.len()).unwrap_or(u32::MAX).min(extent);
        if extent == 0 || (relocations.address != 0 && relocations.address == va) {
            continue;
        }
        let code = s.characteristics & (scn::CNT_CODE | scn::MEM_EXECUTE) != 0;
        if code {
            // (A section at the top of the address space ends there.)
            let top = va.saturating_add(held);
            for (start, end) in cut_code(&s.data, va, (va, top), &starts, &ends, machine) {
                contributions.push(Contribution {
                    section,
                    offset: start - va,
                    size: end - start,
                    characteristics: scn::CNT_CODE
                        | scn::MEM_EXECUTE
                        | scn::MEM_READ
                        | alignment_at(start),
                    module: 0,
                });
            }
        } else {
            // (A section at the top of the address space ends there.)
            let (top, last) = (va.saturating_add(held), va.saturating_add(extent));
            let mut bounds: Vec<u32> = cuts
                .range(va.saturating_add(1)..top.max(va.saturating_add(1)))
                .copied()
                .collect();
            bounds.insert(0, va);
            bounds.push(top);
            if held < extent {
                bounds.push(last);
            }
            bounds.dedup();
            for pair in bounds.windows(2) {
                let (start, end) = (pair[0], pair[1]);
                // (`.pdata` is no contribution's: the raise sorts it.)
                if start == exception.address && exception.address != 0 {
                    continue;
                }
                let uninitialized = start >= top;
                let characteristics = if uninitialized {
                    scn::CNT_UNINITIALIZED_DATA | scn::MEM_READ | scn::MEM_WRITE
                } else {
                    s.characteristics & !(scn::CNT_UNINITIALIZED_DATA | 0x00F0_0000)
                } | alignment_at(start);
                contributions.push(Contribution {
                    section,
                    offset: start - va,
                    size: end - start,
                    characteristics,
                    module: 0,
                });
            }
        }
    }

    // x86's functions, which no `.pdata` gives: each piece of code's
    // start, named by its RVA (an export's by its name, below).
    if machine == Machine::I386 {
        let exported: BTreeSet<u32> = exported.iter().map(|&(rva, _)| rva).collect();
        for c in &contributions {
            let Some(s) = usize::from(c.section)
                .checked_sub(1)
                .and_then(|k| image.sections.get(k))
            else {
                continue;
            };
            let rva = s.virtual_address + c.offset;
            if c.characteristics & scn::CNT_CODE != 0 && !exported.contains(&rva) {
                symbols.push(DebugSymbol {
                    name: Cow::Owned(alloc::format!("function_{rva:08x}").into_bytes()),
                    section: c.section,
                    offset: c.offset,
                    kind: DebugSymbolKind::Public { flags: 2 },
                });
            }
        }
    }
    for (rva, name) in exported {
        if let Some((k, s)) = image
            .sections
            .iter()
            .enumerate()
            .find(|(_, s)| s.virtual_address <= rva && rva < s.virtual_address + s.extent())
        {
            let code = s.characteristics & scn::CNT_CODE != 0;
            symbols.push(DebugSymbol {
                name: Cow::Borrowed(name),
                section: u16::try_from(k + 1).unwrap_or(u16::MAX),
                offset: rva - s.virtual_address,
                kind: DebugSymbolKind::Public {
                    flags: if code { 2 } else { 0 },
                },
            });
        }
    }
    Debug {
        fixups: None,
        contributions,
        modules: vec![Cow::Borrowed(b"* Image *")],
        symbols,
        machine: 0,
        lines: Vec::new(),
    }
}

/// Whether ARM64 unwind information at `rva` (`.xdata`) describes no
/// prolog (its first unwind code is `end` or `end_c`): a fragment of a
/// function, or code with no frame.
fn arm64_no_prolog(file: &ImageFile<'_>, rva: u32) -> bool {
    let read32 = |rva: u32| -> Option<u32> {
        let b = file.bytes_at_rva(Rva(rva), 4).ok()?;
        Some(u32::from_le_bytes(b.try_into().ok()?))
    };
    let Some(w) = read32(rva) else { return false };
    let (mut epilogs, mut words, mut at) = ((w >> 22) & 0x1F, (w >> 27) & 0x1F, rva + 4);
    if epilogs == 0 && words == 0 {
        let Some(x) = read32(at) else { return false };
        epilogs = x & 0xFFFF;
        words = (x >> 16) & 0xFF;
        at += 4;
    }
    if w & (1 << 21) == 0 {
        at += 4 * epilogs;
    }
    words != 0
        && file
            .bytes_at_rva(Rva(at), 1)
            .is_ok_and(|b| matches!(b[0], 0xE4 | 0xE5))
}

/// The targets of the direct calls in `code`, at `rva`: x64's `call
/// rel32`, ARM64's `BL`, decoded in order (x64) or word by word (ARM64).
fn calls_from(code: &[u8], rva: u32, machine: Machine) -> Vec<u32> {
    let mut out = Vec::new();
    if machine == Machine::AMD64 {
        use turbonop_x86::{Mnemonic, Mode, Operand, decode};
        let mut at = 0usize;
        while at < code.len() {
            let Ok(i) = decode(&code[at..], Mode::Bits64) else {
                at += 1;
                continue;
            };
            let n = i.len().max(1);
            if i.mnemonic() == Mnemonic::Call
                && let Some(Operand::Relative(r)) = i.operands().as_slice().first()
            {
                let next = u64::from(rva) + (at + n) as u64;
                if let Ok(t) = u32::try_from(r.target(next)) {
                    out.push(t);
                }
            }
            at += n;
        }
    } else {
        for (k, w) in code.as_chunks::<4>().0.iter().enumerate() {
            let w = u32::from_le_bytes(*w);
            if w & 0xFC00_0000 == 0x9400_0000 {
                let imm = i64::from(w & 0x03FF_FFFF);
                let words = if imm & (1 << 25) != 0 {
                    imm - (1 << 26)
                } else {
                    imm
                };
                let t = i64::from(rva) + 4 * i64::try_from(k).unwrap_or(0) + 4 * words;
                if let Ok(t) = u32::try_from(t) {
                    out.push(t);
                }
            }
        }
    }
    out
}

/// x86's calls: the direct calls' targets in the code reached from
/// `roots` and from the code the image's absolute addresses name (virtual
/// functions' tables, callbacks, switch tables' cases), decoding along
/// the flow of control: through each instruction that falls through, each
/// direct jump's target, and each call's. Decoding stops at a trap, at an
/// indirect jump, outside code, and at a base relocation's site (a switch
/// table's entry: data). (An address that is itself a site's is a
/// table's, not code's.)
fn x86_calls(file: &ImageFile<'_>, image: &model::Image<'_>, roots: &BTreeSet<u32>) -> Vec<u32> {
    use turbonop_isa::{FlowKind, Target};
    use turbonop_x86::{Mode, decode};
    let code: Vec<(u32, &[u8])> = image
        .sections
        .iter()
        .filter(|s| s.characteristics & scn::MEM_EXECUTE != 0)
        .map(|s| {
            (
                s.virtual_address,
                &s.data[..s.data.len().min(s.extent() as usize)],
            )
        })
        .collect();
    let bytes_at = |rva: u32| -> Option<&[u8]> {
        code.iter().find_map(|&(va, bytes)| {
            let at = rva.checked_sub(va)? as usize;
            bytes.get(at..).filter(|b| !b.is_empty())
        })
    };
    let base = image.headers.image_base;
    let sites: BTreeSet<u32> = file
        .base_relocations()
        .filter(|r| r.kind == base_relocation_type::HIGHLOW)
        .map(|r| r.rva.get())
        .collect();
    let mut todo: Vec<u32> = roots.iter().copied().collect();
    for &site in &sites {
        if let Ok(b) = file.bytes_at_rva(Rva(site), 4)
            && let Some(v) = u64::from(u32::from_le_bytes(b.try_into().unwrap_or([0; 4])))
                .checked_sub(base)
                .and_then(|v| u32::try_from(v).ok())
            && bytes_at(v).is_some()
            && !sites.contains(&v)
        {
            todo.push(v);
        }
    }
    let mut seen: BTreeSet<u32> = BTreeSet::new();
    let mut calls: BTreeSet<u32> = BTreeSet::new();
    while let Some(mut at) = todo.pop() {
        while seen.insert(at) && !sites.contains(&at) {
            let Some(bytes) = bytes_at(at) else { break };
            let Ok(i) = decode(bytes, Mode::Bits32) else {
                break;
            };
            let n = u32::try_from(i.len()).unwrap_or(1).max(1);
            let flow = i.flow(u64::from(at));
            if let Target::Direct(t) = flow.target
                && let Ok(t) = u32::try_from(t)
                && bytes_at(t).is_some()
            {
                if flow.kind == FlowKind::Call {
                    calls.insert(t);
                }
                todo.push(t);
            }
            if !flow.falls_through() {
                break;
            }
            at += n;
        }
    }
    calls.into_iter().collect()
}

/// Names of code: the PDB's symbols (tier B), and import thunks (`jmp
/// [IAT slot]`) by what they import, so a handler is known by its name.
fn names<'data>(
    file: &ImageFile<'data>,
    image: &model::Image<'data>,
    debug: &Debug<'data>,
    machine: Machine,
) -> BTreeMap<u32, Vec<u8>> {
    let mut out: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    for s in &debug.symbols {
        if let Some(rva) = symbol_rva(image, s) {
            out.entry(rva).or_insert_with(|| s.name.to_vec());
        }
    }
    // Each IAT slot's name.
    let mut slots: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    // (PE32's entries, x86's, are 4 bytes; PE32+'s 8.)
    let size: u32 = if machine == Machine::I386 { 4 } else { 8 };
    for (lookup, iat) in import_tables(file) {
        let mut i = 0u32;
        // (To the top of the address space, at most.)
        while let Some(offset) = size.checked_mul(i)
            && let (Some(entry), Some(slot)) = (lookup.checked_add(offset), iat.checked_add(offset))
            && let Ok(b) = file.bytes_at_rva(Rva(entry), size)
        {
            let v = b.iter().rev().fold(0u64, |v, &x| v << 8 | u64::from(x));
            if v == 0 || i > 1 << 20 {
                break;
            }
            if v >> (8 * size - 1) == 0
                // (Past the hint.)
                && let Some(at) = u32::try_from(v).ok().and_then(|v| v.checked_add(2))
                && let Ok(name) = file.bytes_at_rva(Rva(at), 1)
                && name.len() == 1
                && let Some(name) = c_string(file, at)
            {
                slots.insert(slot, name);
            }
            i += 1;
        }
    }
    // Each thunk to a slot: x64's `jmp [rip+slot]`; x86's `jmp [slot]`;
    // ARM64's `adrp x16, slot; ldr x16, [x16, slot]; br x16`.
    for s in &image.sections {
        if s.characteristics & scn::MEM_EXECUTE == 0 {
            continue;
        }
        let bytes = &s.data[..s.data.len().min(s.extent() as usize)];
        let va = s.virtual_address;
        if machine == Machine::AMD64 || machine == Machine::I386 {
            for (at, w) in bytes.windows(6).enumerate() {
                if w[0] == 0xFF && w[1] == 0x25 {
                    let disp = i32::from_le_bytes([w[2], w[3], w[4], w[5]]);
                    // (Past the top of the address space: no stub.)
                    let Some(rva) = u32::try_from(at).ok().and_then(|at| va.checked_add(at)) else {
                        continue;
                    };
                    let slot = if machine == Machine::I386 {
                        i64::from(u32::from_le_bytes([w[2], w[3], w[4], w[5]]))
                            - i64::try_from(image.headers.image_base & 0xFFFF_FFFF).unwrap_or(0)
                    } else {
                        i64::from(rva) + 6 + i64::from(disp)
                    };
                    if let Ok(slot) = u32::try_from(slot)
                        && let Some(name) = slots.get(&slot)
                    {
                        out.entry(rva).or_insert_with(|| name.clone());
                    }
                }
            }
        } else {
            let words: Vec<u32> = bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|w| u32::from_le_bytes(*w))
                .collect();
            for (k, w) in words.windows(3).enumerate() {
                if w[0] & 0x9F00_001F == 0x9000_0010
                    && w[1] & 0xFFC0_03FF == 0xF940_0210
                    && w[2] == 0xD61F_0200
                {
                    let Some(pc) = u32::try_from(k)
                        .ok()
                        .and_then(|k| k.checked_mul(4))
                        .and_then(|k| va.checked_add(k))
                    else {
                        continue;
                    };
                    let page = adrp_page(w[0], pc);
                    let slot = page.wrapping_add(((w[1] >> 10) & 0xFFF) * 8);
                    if let Some(name) = slots.get(&slot) {
                        out.entry(pc).or_insert_with(|| name.clone());
                    }
                }
            }
        }
    }
    out
}

/// A NUL-terminated string at `rva`, at most 4 KB.
fn c_string(file: &ImageFile<'_>, rva: u32) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for i in 0..4096 {
        let b = file.bytes_at_rva(Rva(rva + i), 1).ok()?[0];
        if b == 0 {
            return Some(out);
        }
        out.push(b);
    }
    None
}

/// Each import descriptor's lookup table and IAT (the IAT if it has no
/// lookup table), where its IAT isn't bound.
fn import_tables(file: &ImageFile<'_>) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let Some(d) = file.data_directory(directory::IMPORT) else {
        return out;
    };
    let start = d.virtual_address.get();
    if start == 0 {
        return out;
    }
    for i in 0..1 << 16 {
        let Ok(b) = file.bytes_at_rva(Rva(start + 20 * i), 20) else {
            break;
        };
        let w = |k: usize| u32::from_le_bytes([b[k], b[k + 1], b[k + 2], b[k + 3]]);
        if b.iter().all(|&x| x == 0) {
            break;
        }
        let (lookup, iat) = (w(0), w(16));
        if iat != 0 {
            out.push((if lookup != 0 { lookup } else { iat }, iat));
        }
    }
    out
}

/// The page an `ADRP` at `pc` makes.
fn adrp_page(w: u32, pc: u32) -> u32 {
    let imm = ((w >> 5) & 0x7_FFFF) << 2 | ((w >> 29) & 3);
    let imm = if imm & (1 << 20) != 0 {
        i64::from(imm) - (1 << 21)
    } else {
        i64::from(imm)
    };
    // (RVAs wrap as the address arithmetic does.)
    (i64::from(pc & !0xFFF) + imm * 4096).to_le_bytes()[..4]
        .try_into()
        .map_or(0, u32::from_le_bytes)
}

/// What inference reads.
struct Context<'a, 'data> {
    file: &'a ImageFile<'data>,
    machine: Machine,
    layout: &'a Layout<'data>,
    /// The PDB's symbols' RVAs, sorted (tier B).
    symbols: &'a [u32],
    tier: Tier,
    base: u64,
    /// Names of code, by RVA.
    names: BTreeMap<u32, Vec<u8>>,
    /// The TLS directory's: `_tls_index`'s RVA, and the template's RVA
    /// and size (its raw data's).
    tls: Option<Tls>,
}

/// What code that reads a thread-local needs of the TLS directory.
#[derive(Clone, Copy, Debug)]
struct Tls {
    index: u32,
    start: u32,
    size: u32,
}

/// What a field says of the place it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Meaning {
    /// The start of something (a table the format defines says so).
    Start,
    /// Where control enters code.
    Entry,
    /// An address, nothing more.
    Value,
}

/// The handlers whose data is known (as layer 3 knows them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Handler {
    Plain,
    Scopes,
    Fh3,
    Fh4,
}

fn handler(name: &[u8]) -> Option<Handler> {
    let name = name.strip_prefix(b"#").unwrap_or(name);
    Some(match name {
        b"__GSHandlerCheck" => Handler::Plain,
        b"__C_specific_handler" | b"__C_specific_handler_noexcept" | b"__GSHandlerCheck_SEH" => {
            Handler::Scopes
        }
        b"__CxxFrameHandler3" | b"__GSHandlerCheck_EH" => Handler::Fh3,
        b"__CxxFrameHandler4" | b"__GSHandlerCheck_EH4" => Handler::Fh4,
        _ => return None,
    })
}

impl Context<'_, '_> {
    fn read32(&self, rva: u32) -> Option<u32> {
        let b = self.file.bytes_at_rva(Rva(rva), 4).ok()?;
        Some(u32::from_le_bytes(b.try_into().ok()?))
    }

    fn record(
        kind: u16,
        site: u32,
        target: u32,
        confidence: Confidence,
        source: Source,
    ) -> Inferred {
        Inferred {
            record: Fixup {
                kind,
                flags: 0,
                site,
                target,
            },
            confidence,
            source,
        }
    }

    /// What a field that names the start of something (a table the
    /// format defines says so) names at `point`: the symbol at it, else
    /// (tier B) the last symbol before it in its piece, else its piece's
    /// start; tier C names a place in code from its piece's start (a
    /// function's), and a place in data itself. At two pieces' boundary,
    /// the second, for certain. `None` outside every piece.
    fn target_of(&self, point: u32) -> Option<(u32, Confidence)> {
        self.named(point, Meaning::Start)
    }

    /// [`target_of`](Self::target_of) a value that enters code where it
    /// lands (a call's, a branch's): in tier C, the point itself.
    fn entry_of(&self, point: u32) -> Option<(u32, Confidence)> {
        self.named(point, Meaning::Entry)
    }

    /// [`target_of`](Self::target_of) an address nothing says more of (a
    /// base relocation's, a RIP-relative operand's): in code, as an entry
    /// (a function's address); in data, at two pieces' boundary, one of
    /// two (an array's end is the next one's start).
    fn value_of(&self, point: u32) -> Option<(u32, Confidence)> {
        self.named(point, Meaning::Value)
    }

    fn named(&self, point: u32, meaning: Meaning) -> Option<(u32, Confidence)> {
        let Some((k, offset)) = self.layout.place(point) else {
            // (In the headers: the image's base, plus.)
            let first = self.layout.outputs.first().map_or(0, |o| o.rva);
            return (point < first).then_some((0, Confidence::Certain));
        };
        let pieces = &self.layout.pieces;
        let p = pieces[k];
        let code = self.layout.is_code(&p) && offset < p.size;
        let meaning = match meaning {
            Meaning::Value if code => Meaning::Entry,
            m => m,
        };
        // (Where the piece before ends here, or in the padding before
        // here.)
        let boundary = offset == 0 && k > 0 && pieces[k - 1].output == p.output;
        let confidence = if boundary && meaning == Meaning::Value {
            Confidence::OneOf(2)
        } else {
            Confidence::Certain
        };
        let target = match self.tier {
            // (In code, from the function's start, as a compiler names a
            // place in a function; in data, the place itself.)
            Tier::C if code && meaning == Meaning::Start => p.rva,
            Tier::C => point,
            Tier::B => {
                if self.symbols.binary_search(&point).is_ok() {
                    point
                } else {
                    let i = self.symbols.partition_point(|&s| s <= point);
                    match i.checked_sub(1).map(|i| self.symbols[i]) {
                        Some(s) if s >= p.rva => s,
                        _ => p.rva,
                    }
                }
            }
        };
        Some((target, confidence))
    }

    /// What a range's end at `point` names: the piece it ends, where it is
    /// one's end and the next's start.
    fn end_of(&self, point: u32) -> Option<(u32, Confidence)> {
        let (k, offset) = self.layout.place(point)?;
        let pieces = &self.layout.pieces;
        if offset == 0 && k > 0 && pieces[k - 1].output == pieces[k].output {
            let p = pieces[k - 1];
            let target = match self.tier {
                Tier::C => p.rva,
                Tier::B => {
                    let i = self.symbols.partition_point(|&s| s < point);
                    match i.checked_sub(1).map(|i| self.symbols[i]) {
                        Some(s) if s >= p.rva => s,
                        _ => p.rva,
                    }
                }
            };
            return Some((target, Confidence::Certain));
        }
        self.target_of(point)
    }

    /// Every base relocation, an absolute reference.
    fn base_relocations(&self, out: &mut Vec<Inferred>) -> Result<(), RaiseError> {
        // (x86 has no 64-bit type: a `DIR64` base relocation is refused.)
        let (addr64, addr32) = if self.machine == Machine::I386 {
            (u16::MAX, i386::DIR32)
        } else if self.machine == Machine::AMD64 {
            (amd64::ADDR64, amd64::ADDR32)
        } else {
            (arm64::ADDR64, arm64::ADDR32)
        };
        for r in self.file.base_relocations() {
            let site = r.rva.get();
            let (kind, value) = match r.kind {
                base_relocation_type::ABSOLUTE => continue,
                base_relocation_type::DIR64 if self.machine != Machine::I386 => {
                    let Ok(b) = self.file.bytes_at_rva(Rva(site), 8) else {
                        return Err(image_error(site, ImageProblem::SiteUninitialized));
                    };
                    (addr64, u64::from_le_bytes(b.try_into().unwrap_or([0; 8])))
                }
                base_relocation_type::HIGHLOW => {
                    let v = self
                        .read32(site)
                        .ok_or_else(|| image_error(site, ImageProblem::SiteUninitialized))?;
                    (addr32, u64::from(v))
                }
                kind => {
                    return Err(RaiseError::Unsupported(Unsupported::BaseRelocationType(
                        kind,
                    )));
                }
            };
            // (A 32-bit field holds an address's low half: from the base's.)
            let base = if kind == addr32 {
                self.base & 0xFFFF_FFFF
            } else {
                self.base
            };
            let point = value
                .checked_sub(base)
                .and_then(|p| u32::try_from(p).ok())
                .filter(|&p| p <= self.layout.size_of_image);
            let (target, confidence) = match point.and_then(|p| self.value_of(p)) {
                Some(t) => t,
                // A value outside the image, which the loader relocates
                // all the same: from the place its low half names (a far
                // pointer: a selector above a 32-bit offset), else from
                // the image's base.
                None => {
                    let low =
                        (value & 0xFFFF_FFFF).wrapping_sub(self.base & 0xFFFF_FFFF) & 0xFFFF_FFFF;
                    let named = u32::try_from(low)
                        .ok()
                        .filter(|&l| l < self.layout.size_of_image)
                        .and_then(|l| self.value_of(l));
                    (named.map_or(0, |n| n.0), Confidence::Likely)
                }
            };
            out.push(Self::record(
                kind,
                site,
                target,
                confidence,
                Source::BaseRelocation,
            ));
        }
        Ok(())
    }

    /// An image-relative field at `site` holding `value` (0: none).
    fn rva_field(&self, out: &mut Vec<Inferred>, site: u32, value: u32, end: bool, source: Source) {
        if value == 0 {
            return;
        }
        let found = if end {
            self.end_of(value)
        } else {
            self.target_of(value)
        };
        if let Some((target, confidence)) = found {
            out.push(Self::record(
                addr32nb(self.machine),
                site,
                target,
                confidence,
                source,
            ));
        }
    }

    /// `.pdata`, the unwind information it names, and the handlers' tables.
    fn runtime_functions(&self, out: &mut Vec<Inferred>, unread: &mut u32) {
        let Some(d) = self.file.data_directory(directory::EXCEPTION) else {
            return;
        };
        let (start, size) = (d.virtual_address.get(), d.size.get());
        // (x86 has no `.pdata`: its exception directory isn't used.)
        if start == 0 || self.machine == Machine::I386 {
            return;
        }
        let x64 = self.machine == Machine::AMD64;
        let stride = if x64 { 12 } else { 8 };
        let mut unwind: BTreeSet<u32> = BTreeSet::new();
        for i in 0..size / stride {
            let at = start + i * stride;
            let Some(begin) = self.read32(at) else { break };
            self.rva_field(out, at, begin, false, Source::RuntimeFunction);
            if x64 {
                // (The end: from the function's start.)
                if let (Some(end), Some(info)) = (self.read32(at + 4), self.read32(at + 8)) {
                    if end > begin {
                        out.push(Self::record(
                            amd64::ADDR32NB,
                            at + 4,
                            begin,
                            Confidence::Certain,
                            Source::RuntimeFunction,
                        ));
                    }
                    self.rva_field(out, at + 8, info & !1, false, Source::RuntimeFunction);
                    if info & 1 == 0 {
                        unwind.insert(info);
                    }
                }
            } else if let Some(w) = self.read32(at + 4)
                && w & 3 == 0
            {
                self.rva_field(out, at + 4, w, false, Source::RuntimeFunction);
                unwind.insert(w);
            }
        }
        let mut seen = BTreeSet::new();
        let mut todo: Vec<u32> = unwind.into_iter().collect();
        while let Some(u) = todo.pop() {
            if u == 0 || !seen.insert(u) {
                continue;
            }
            if let Some(chained) = self.unwind(out, u, unread) {
                todo.push(chained);
            }
        }
    }

    /// The unwind information at `u`: its chained entry's fields, or its
    /// handler's and the handler's data's. The chained entry's unwind
    /// information, if any.
    fn unwind(&self, out: &mut Vec<Inferred>, u: u32, unread: &mut u32) -> Option<u32> {
        let x64 = self.machine == Machine::AMD64;
        let (handler_at, chained_at) = if x64 {
            let b = self.file.bytes_at_rva(Rva(u), 4).ok()?;
            let flags = b[0] >> 3;
            let codes = u + 4 + 2 * ((u32::from(b[2]) + 1) & !1);
            if flags & 4 != 0 {
                (None, Some(codes))
            } else if flags & 3 != 0 {
                (Some(codes), None)
            } else {
                (None, None)
            }
        } else {
            let w = self.read32(u)?;
            let exception = (w >> 20) & 1 == 1;
            let single = (w >> 21) & 1 == 1;
            let (mut epilogues, mut words, mut header) = ((w >> 22) & 0x1F, (w >> 27) & 0x1F, 4);
            if epilogues == 0 && words == 0 {
                let w = self.read32(u + 4)?;
                (epilogues, words, header) = (w & 0xFFFF, (w >> 16) & 0xFF, 8);
            }
            let scopes = if single { 0 } else { epilogues * 4 };
            (exception.then_some(u + header + scopes + words * 4), None)
        };
        if let Some(c) = chained_at {
            let begin = self.read32(c)?;
            let end = self.read32(c + 4)?;
            let info = self.read32(c + 8)?;
            self.rva_field(out, c, begin, false, Source::Unwind);
            if end > begin {
                out.push(Self::record(
                    amd64::ADDR32NB,
                    c + 4,
                    self.target_of(begin).map_or(begin, |t| t.0),
                    Confidence::Certain,
                    Source::Unwind,
                ));
            }
            self.rva_field(out, c + 8, info & !1, false, Source::Unwind);
            return Some(info & !1);
        }
        let field = handler_at?;
        let h = self.read32(field)?;
        self.rva_field(out, field, h, false, Source::Unwind);
        let data = field + 4;
        // (A handler not known here: its data isn't followed, and may hold
        // anything, RVAs unaligned among them.)
        let Some(kind) = self.names.get(&h).and_then(|n| handler(n)) else {
            *unread += 1;
            return None;
        };
        let ok = match kind {
            Handler::Plain => true,
            Handler::Scopes => self.scope_table(out, data),
            Handler::Fh3 | Handler::Fh4 => {
                let Some(info) = self.read32(data) else {
                    *unread += 1;
                    return None;
                };
                self.rva_field(out, data, info, false, Source::Unwind);
                if kind == Handler::Fh3 {
                    self.fh3(out, info)
                } else {
                    self.fh4(out, info)
                }
            }
        };
        if !ok {
            *unread += 1;
        }
        None
    }

    /// The references of EH table fields `references`, of a table at
    /// `place`.
    fn eh_fields(&self, out: &mut Vec<Inferred>, place: u32, references: &[EhReference]) {
        for r in references {
            let site = place + r.offset;
            let Some(value) = self.read32(site) else {
                continue;
            };
            // (0: none; a scope's handler 1: `EXCEPTION_EXECUTE_HANDLER`.)
            if value <= 1 {
                continue;
            }
            self.rva_field(out, site, value, false, Source::ExceptionTable);
        }
    }

    /// A scope table at `at`.
    fn scope_table(&self, out: &mut Vec<Inferred>, at: u32) -> bool {
        let Some(bytes) = turbonop_pe_image::eh_tables::EhSource::bytes(self.file, Rva(at)) else {
            return false;
        };
        let Ok(table) = ScopeTable::decode(bytes) else {
            return false;
        };
        let Ok(references) = table.encode(&mut Vec::new()) else {
            return false;
        };
        for r in &references {
            let site = at + r.offset;
            let Some(value) = self.read32(site) else {
                continue;
            };
            if value <= 1 {
                continue;
            }
            // (A scope's end, the second word of each, is a range's end.)
            let end = (r.offset - 4) % 16 == 4;
            self.rva_field(out, site, value, end, Source::ExceptionTable);
        }
        true
    }

    /// An FH3 `FuncInfo` at `at`, and the tables it names.
    fn fh3(&self, out: &mut Vec<Inferred>, at: u32) -> bool {
        let Ok(t) = Fh3Tables::read(self.file, Rva(at)) else {
            return false;
        };
        let mut scratch = Vec::new();
        let Ok(r) = t.func_info.value.encode(&mut scratch) else {
            return false;
        };
        self.eh_fields(out, t.func_info.place.get(), &r);
        macro_rules! records {
            ($located:expr) => {
                if let Some(l) = $located {
                    let Ok(r) = encode_fh3_records(&l.value, &mut scratch) else {
                        return false;
                    };
                    self.eh_fields(out, l.place.get(), &r);
                }
            };
        }
        records!(&t.unwind_map);
        records!(&t.try_block_map);
        for a in &t.handler_arrays {
            records!(a);
        }
        records!(&t.ip_to_state_map);
        records!(&t.exception_specification_types);
        if let Some(l) = &t.exception_specification {
            let Ok(r) = encode_fh3_records(core::slice::from_ref(&l.value), &mut scratch) else {
                return false;
            };
            self.eh_fields(out, l.place.get(), &r);
        }
        true
    }

    /// An FH4 `FuncInfo4` at `at`, and the tables it names.
    fn fh4(&self, out: &mut Vec<Inferred>, at: u32) -> bool {
        let Ok(t) = Fh4Tables::read(self.file, Rva(at)) else {
            return false;
        };
        let mut scratch = Vec::new();
        let r = Fh4FuncInfo::encode(&t.func_info.value, &mut scratch);
        self.eh_fields(out, t.func_info.place.get(), &r);
        if let Some(l) = &t.unwind_map {
            let Ok(r) = Fh4UnwindEntry::encode_map(&l.value, &mut scratch) else {
                return false;
            };
            self.eh_fields(out, l.place.get(), &r);
        }
        if let Some(l) = &t.try_block_map {
            let Ok(r) = Fh4TryBlock::encode_map(&l.value, &mut scratch) else {
                return false;
            };
            self.eh_fields(out, l.place.get(), &r);
        }
        for l in &t.handler_arrays {
            let Ok(r) = Fh4CatchHandler::encode_array(&l.value, &mut scratch) else {
                return false;
            };
            self.eh_fields(out, l.place.get(), &r);
        }
        if let Fh4IpToState::Separated { segment_map, .. } = &t.ip_to_state {
            let Ok(r) = Fh4Segment::encode_map(&segment_map.value, &mut scratch) else {
                return false;
            };
            self.eh_fields(out, segment_map.place.get(), &r);
        }
        true
    }

    /// The guard tables' entries: each an RVA.
    fn guard_tables(&self, out: &mut Vec<Inferred>) {
        let Some(config) = self.file.load_config() else {
            return;
        };
        let guard_stride = 4 + u32::try_from(config.guard_table_stride()).unwrap_or(0);
        for (table, count, which) in GUARD_TABLES {
            let stride = stride_of(which, guard_stride);
            let (Some(va), Some(n)) = (config.get(table), config.get(count)) else {
                continue;
            };
            let Some(start) = va
                .checked_sub(self.base)
                .and_then(|r| u32::try_from(r).ok())
                .filter(|_| va != 0)
            else {
                continue;
            };
            for i in 0..u32::try_from(n).unwrap_or(0).min(1 << 24) {
                let site = start + i * stride;
                let Some(v) = self.read32(site) else { break };
                // (Each names a place in code exactly: a function, or a
                // label a call returns to.)
                if let Some((target, confidence)) = self.entry_of(v) {
                    out.push(Self::record(
                        addr32nb(self.machine),
                        site,
                        target,
                        confidence,
                        Source::GuardTable,
                    ));
                }
            }
        }
    }

    /// The tables lowering sorts, start and end: the exception directory's
    /// and the guard tables.
    fn sorted_tables(&self) -> Vec<(u32, u32)> {
        let mut out = Vec::new();
        if let Some(d) = self.file.data_directory(directory::EXCEPTION)
            && d.size.get() != 0
        {
            let start = d.virtual_address.get();
            out.push((start, start.saturating_add(d.size.get())));
        }
        if let Some(config) = self.file.load_config() {
            let guard_stride = 4 + u32::try_from(config.guard_table_stride()).unwrap_or(0);
            for (table, count, which) in GUARD_TABLES {
                let stride = stride_of(which, guard_stride);
                if let (Some(va), Some(n)) = (config.get(table), config.get(count))
                    && let Some(start) = va
                        .checked_sub(self.base)
                        .and_then(|r| u32::try_from(r).ok())
                    && va != 0
                {
                    let n = u32::try_from(n).unwrap_or(u32::MAX);
                    out.push((start, start.saturating_add(n.saturating_mul(stride))));
                }
            }
        }
        out
    }

    /// Whether `rva` is in code.
    fn in_code(&self, rva: u32) -> bool {
        self.layout.piece_holding(rva).is_some_and(|k| {
            let p = &self.layout.pieces[k];
            self.layout.outputs[usize::from(p.output)].characteristics & scn::MEM_EXECUTE != 0
        })
    }

    /// RTTI and C++ throw information, by their shape (see
    /// [`Source::Rtti`]): every image-relative field, `Likely`.
    #[allow(clippy::too_many_lines)]
    fn rtti(&self, out: &mut Vec<Inferred>) {
        // (x86's RTTI holds absolute addresses, each with its base
        // relocation.)
        if self.machine == Machine::I386 {
            return;
        }
        // The data the file holds, outside code, `.pdata`, and the base
        // relocations: 4-byte words, by RVA.
        let mut words: Vec<(u32, &[u8])> = Vec::new();
        for o in &self.layout.outputs {
            if o.characteristics & scn::MEM_EXECUTE != 0 || o.contents != OutputContents::Pieces {
                continue;
            }
            words.push((o.rva, o.bytes));
        }
        let word = |rva: u32| self.read32(rva);
        // Type descriptors: a base-relocated pointer (the type_info
        // vtable), 8 bytes, then a decorated name `.?A`.
        let mut types: BTreeSet<u32> = BTreeSet::new();
        for r in self.file.base_relocations() {
            if r.kind != base_relocation_type::DIR64 {
                continue;
            }
            let at = r.rva.get();
            if let Ok(name) = self.file.bytes_at_rva(Rva(at + 16), 3)
                && name == b".?A"
            {
                types.insert(at);
            }
        }
        if types.is_empty() {
            return;
        }
        let mut found: BTreeMap<u32, u32> = BTreeMap::new();
        let mut field = |site: u32, value: u32| {
            if value != 0 {
                found.insert(site, value);
            }
        };
        let mut hierarchies: BTreeSet<u32> = BTreeSet::new();
        let mut catchable: BTreeSet<u32> = BTreeSet::new();
        for &(start, bytes) in &words {
            let held = u32::try_from(bytes.len()).unwrap_or(0);
            let mut at = (4 - start % 4) % 4;
            while at + 28 <= held {
                let rva = start + at;
                let w = |k: u32| {
                    let i = (at + k) as usize;
                    u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]])
                };
                // A complete object locator: signature 1, its type
                // descriptor, its hierarchy, and its own RVA.
                if w(0) == 1 && types.contains(&w(12)) && w(20) == rva {
                    field(rva + 12, w(12));
                    field(rva + 16, w(16));
                    field(rva + 20, w(20));
                    hierarchies.insert(w(16));
                }
                // A catchable type: properties, its type descriptor, where
                // the object is (a member displacement: `pdisp` -1 or
                // not), its size, and its copy function (or 0).
                let pdisp = w(12) as i32;
                if w(0) < 0x100
                    && types.contains(&w(4))
                    && pdisp >= -1
                    && (w(24) == 0 || self.in_code(w(24)))
                {
                    field(rva + 4, w(4));
                    field(rva + 24, w(24));
                    catchable.insert(rva);
                }
                at += 4;
            }
        }
        // Each hierarchy's base class array, and each base class's type
        // and hierarchy.
        let mut todo: Vec<u32> = hierarchies.iter().copied().collect();
        let mut seen = BTreeSet::new();
        while let Some(h) = todo.pop() {
            if !seen.insert(h) {
                continue;
            }
            let (Some(n), Some(array)) = (word(h + 8), word(h + 12)) else {
                continue;
            };
            if n > 4096 {
                continue;
            }
            field(h + 12, array);
            for i in 0..n {
                let Some(d) = word(array + 4 * i) else { break };
                field(array + 4 * i, d);
                if let Some(t) = word(d) {
                    field(d, t);
                }
                if let (Some(attributes), Some(hierarchy)) = (word(d + 20), word(d + 24))
                    && attributes & 0x40 != 0
                {
                    field(d + 24, hierarchy);
                    todo.push(hierarchy);
                }
            }
        }
        // Catchable type arrays: a count, then that many catchable types;
        // and throw information: attributes, an unwind function, a
        // forward-compatibility function, and a catchable type array.
        let mut arrays: BTreeSet<u32> = BTreeSet::new();
        for &(start, bytes) in &words {
            let held = u32::try_from(bytes.len()).unwrap_or(0);
            let mut at = (4 - start % 4) % 4;
            while at + 8 <= held {
                let rva = start + at;
                let n = word(rva).unwrap_or(0);
                if (1..=64).contains(&n)
                    && (0..n).all(|i| word(rva + 4 + 4 * i).is_some_and(|c| catchable.contains(&c)))
                {
                    for i in 0..n {
                        field(rva + 4 + 4 * i, word(rva + 4 + 4 * i).unwrap_or(0));
                    }
                    arrays.insert(rva);
                }
                at += 4;
            }
        }
        for &(start, bytes) in &words {
            let held = u32::try_from(bytes.len()).unwrap_or(0);
            let mut at = (4 - start % 4) % 4;
            while at + 16 <= held {
                let rva = start + at;
                let w = |k: u32| word(rva + k).unwrap_or(u32::MAX);
                let function = |v: u32| v == 0 || self.in_code(v);
                if arrays.contains(&w(12)) && w(0) < 0x100 && function(w(4)) && function(w(8)) {
                    field(rva + 4, w(4));
                    field(rva + 8, w(8));
                    field(rva + 12, w(12));
                }
                at += 4;
            }
        }
        for (site, value) in found {
            if let Some((target, _)) = self.target_of(value) {
                out.push(Self::record(
                    addr32nb(self.machine),
                    site,
                    target,
                    Confidence::Likely,
                    Source::Rtti,
                ));
            }
        }
    }

    /// The import directory and its tables, and the delay-load imports'.
    fn imports(&self, out: &mut Vec<Inferred>) {
        if let Some(d) = self.file.data_directory(directory::IMPORT)
            && d.virtual_address.get() != 0
        {
            let start = d.virtual_address.get();
            for i in 0..1 << 16 {
                let at = start + 20 * i;
                let Ok(b) = self.file.bytes_at_rva(Rva(at), 20) else {
                    break;
                };
                if b.iter().all(|&x| x == 0) {
                    break;
                }
                let w = |k: usize| u32::from_le_bytes([b[k], b[k + 1], b[k + 2], b[k + 3]]);
                let bound = w(4) != 0;
                for field in [0u32, 12, 16] {
                    self.rva_field(out, at + field, w(field as usize), false, Source::Import);
                }
                self.thunk_table(out, w(0), Source::Import);
                if !bound {
                    self.thunk_table(out, w(16), Source::Import);
                }
            }
        }
        if let Some(d) = self.file.data_directory(directory::DELAY_IMPORT)
            && d.virtual_address.get() != 0
        {
            let start = d.virtual_address.get();
            for i in 0..1 << 16 {
                let at = start + 32 * i;
                let Ok(b) = self.file.bytes_at_rva(Rva(at), 32) else {
                    break;
                };
                if b.iter().all(|&x| x == 0) {
                    break;
                }
                let w = |k: usize| u32::from_le_bytes([b[k], b[k + 1], b[k + 2], b[k + 3]]);
                // (Only RVA-based descriptors: the attributes' bit 0.)
                if w(0) & 1 == 0 {
                    continue;
                }
                for field in [4u32, 8, 12, 16, 20, 24] {
                    self.rva_field(
                        out,
                        at + field,
                        w(field as usize),
                        false,
                        Source::DelayImport,
                    );
                }
                self.thunk_table(out, w(16), Source::DelayImport);
            }
        }
    }

    /// A lookup table's (or an unbound IAT's) entries at `at`: each an RVA
    /// of a hint and a name, unless by ordinal.
    fn thunk_table(&self, out: &mut Vec<Inferred>, at: u32, source: Source) {
        if at == 0 {
            return;
        }

        // (PE32's entries, x86's, are 4 bytes, the ordinal flag their top
        // bit; PE32+'s 8.)
        let size = if self.machine == Machine::I386 { 4 } else { 8 };
        for i in 0..1u32 << 20 {
            let site = at + size * i;
            let Ok(b) = self.file.bytes_at_rva(Rva(site), size) else {
                break;
            };
            let v = b.iter().rev().fold(0u64, |v, &x| v << 8 | u64::from(x));
            if v == 0 {
                break;
            }
            if v >> (8 * size - 1) == 0
                && let Ok(v) = u32::try_from(v)
            {
                self.rva_field(out, site, v, false, source);
            }
        }
    }

    /// The references decoded code holds, every code piece on every core:
    /// those found, the spans of code that are data, and the short
    /// branches leaving their pieces.
    #[allow(clippy::type_complexity)]
    fn code(&self) -> (Vec<Inferred>, Vec<(u32, u32)>, u32, Vec<JumpTable>) {
        let layout = self.layout;
        let pieces: Vec<usize> = (0..layout.pieces.len())
            .filter(|&k| {
                let p = &layout.pieces[k];
                let o = &layout.outputs[usize::from(p.output)];
                o.characteristics & scn::MEM_EXECUTE != 0
                    && o.contents == OutputContents::Pieces
                    && !layout.held(p).is_empty()
            })
            .collect();
        // (x86: where the absolute addresses land in code, sorted: a
        // switch table's cases, the code after its table among them.)
        let labels: Vec<u32> = if self.machine == Machine::I386 {
            let mut v: Vec<u32> = self
                .file
                .base_relocations()
                .filter(|r| r.kind == base_relocation_type::HIGHLOW)
                .filter_map(|r| self.read32(r.rva.get()))
                .filter_map(|v| u64::from(v).checked_sub(self.base & 0xFFFF_FFFF))
                .filter_map(|v| u32::try_from(v).ok())
                .filter(|&v| self.in_code(v))
                .collect();
            v.sort_unstable();
            v.dedup();
            v
        } else {
            Vec::new()
        };
        let swept = turbonop_par::map_balanced(&pieces, 16, |&k| {
            if self.machine == Machine::AMD64 {
                let (mut f, s, n) = self.sweep_x64(k);
                let (t, tables) = self.jump_tables_x64(k);
                f.extend(t);
                (f, s, n, tables)
            } else if self.machine == Machine::I386 {
                let (f, s, n) = self.sweep_x86(k, &labels);
                (f, s, n, Vec::new())
            } else {
                let (f, s, n) = self.sweep_arm64(k);
                (f, s, n, Vec::new())
            }
        });
        let mut found = Vec::new();
        let mut spans = Vec::new();
        let mut short = 0;
        let mut tables = Vec::new();
        for (f, s, n, t) in swept {
            found.extend(f);
            spans.extend(s);
            short += n;
            tables.extend(t);
        }
        spans.sort_unstable();
        tables.sort_unstable();
        (found, spans, short, tables)
    }

    /// LLVM's jump tables in x64 piece `k` (a function's code), whose
    /// entries are each case's distance from the table, in data
    /// ([`llvm_jump_tables`] finds their shapes), each entry naming an
    /// instruction's start in the piece. Each entry is a `REL32` record to
    /// its case (its addend the table's distance from the entry's end),
    /// certain: the code says where the table is, how many entries it has,
    /// and what each means. The records, and each table found: (the jump's
    /// RVA, the table's RVA, its entries).
    fn jump_tables_x64(&self, k: usize) -> (Vec<Inferred>, Vec<JumpTable>) {
        let layout = self.layout;
        let p = layout.pieces[k];
        if !layout.is_code(&p) {
            return (Vec::new(), Vec::new());
        }
        let bytes = layout.held(&p);
        let Some((starts, shapes)) = llvm_jump_tables(bytes, p.rva) else {
            return (Vec::new(), Vec::new());
        };
        let mut out = Vec::new();
        let mut tables = Vec::new();
        for (jump, t, count) in shapes {
            // The table: in data, each entry naming an instruction's start
            // in this piece.
            let Some((tk, _)) = layout.place(t) else {
                continue;
            };
            if layout.is_code(&layout.pieces[tk]) {
                continue;
            }
            let mut entries = Vec::with_capacity(count as usize);
            for e in 0..count {
                let site = t + 4 * e;
                let Some(v) = self.read32(site) else {
                    break;
                };
                let case = i64::from(t) + i64::from(v as i32);
                let Some(o) = case
                    .checked_sub(i64::from(p.rva))
                    .and_then(|o| usize::try_from(o).ok())
                    .filter(|&o| o < bytes.len() && starts[o])
                else {
                    break;
                };
                // (A case: its label, the place itself.)
                let case = p.rva + u32::try_from(o).unwrap_or(0);
                entries.push(Self::record(
                    amd64::REL32,
                    site,
                    case,
                    Confidence::Certain,
                    Source::JumpTable,
                ));
            }
            if entries.len() != count as usize {
                continue;
            }
            out.extend(entries);
            tables.push(JumpTable {
                jump: p.rva + u32::try_from(jump).unwrap_or(0),
                table: t,
                entries: count,
            });
        }
        (out, tables)
    }

    /// Where decoding piece `k` starts again: its symbols (tier B), as
    /// offsets.
    fn anchors(&self, k: usize) -> Vec<u32> {
        let p = &self.layout.pieces[k];
        let from = self.symbols.partition_point(|&s| s < p.rva);
        let mut out: Vec<u32> = self.symbols[from..]
            .iter()
            .take_while(|&&s| s < p.end())
            .map(|&s| s - p.rva)
            .collect();
        if out.first() != Some(&0) {
            out.insert(0, 0);
        }
        out
    }

    /// x64 piece `k` decoded.
    #[allow(clippy::too_many_lines)]
    fn sweep_x64(&self, k: usize) -> (Vec<Inferred>, Vec<(u32, u32)>, u32) {
        use turbonop_x86::{Mnemonic, Mode, Operand, RegisterClass, decode};
        let layout = self.layout;
        let p = layout.pieces[k];
        let code = layout.is_code(&p);
        let bytes = layout.held(&p);
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        // (A piece running past the top of the address space is no code.)
        if p.rva.checked_add(len).is_none() {
            return (Vec::new(), Vec::new(), 0);
        }
        let anchors = self.anchors(k);
        let size_of_image = i64::from(layout.size_of_image);
        let operand_confidence = if code {
            Confidence::Certain
        } else {
            Confidence::Likely
        };
        let mut out = Vec::new();
        let mut tables: Vec<u32> = Vec::new();
        let mut short = 0;
        // Registers holding the image's address, by index.
        let mut base: u32 = 0;
        // Thread-locals: registers holding `_tls_index`, the thread's
        // array of TLS blocks (`gs:[58h]`), and its block for this image;
        // and registers holding an offset that may be a thread-local's
        // (`mov r32, imm32`: its field's RVA and value).
        let mut tls = TlsRegisters::default();
        let mut at = 0u32;
        let next_anchor = |at: u32| -> u32 {
            let i = anchors.partition_point(|&a| a <= at);
            anchors.get(i).copied().unwrap_or(len).min(len)
        };
        let gpr = |r: turbonop_x86::Register| {
            matches!(r.class(), RegisterClass::Gpr64 | RegisterClass::Gpr32)
        };
        while at < len {
            if tables.contains(&(p.rva + at)) {
                at = next_anchor(at);
                base = 0;
                tls = TlsRegisters::default();
                continue;
            }
            let end = next_anchor(at);
            if anchors.binary_search(&at).is_ok() {
                tls = TlsRegisters::default();
            }
            let Ok(i) = decode(&bytes[at as usize..end as usize], Mode::Bits64) else {
                at += 1;
                base = 0;
                tls = TlsRegisters::default();
                continue;
            };
            let n = u32::try_from(i.len()).unwrap_or(1).max(1);
            let next = at + n;
            let pc_next = i64::from(p.rva) + i64::from(next);
            let ib = &bytes[at as usize..next as usize];
            let ops = i.operands();
            let ops = ops.as_slice();
            // (The immediate after a displacement: its encoded size, from
            // the bytes at the instruction's end.)
            let imm = ops.iter().find_map(|o| match o {
                Operand::Immediate(x) => Some(*x),
                _ => None,
            });
            let disp_at = |disp: i64| -> Option<u32> {
                let tails: &[u32] = if imm.is_some() { &[1, 2, 4] } else { &[0] };
                tails.iter().find_map(|&t| {
                    let o = n.checked_sub(4 + t)?;
                    let f = ib.get(o as usize..o as usize + 4)?;
                    let v = i64::from(i32::from_le_bytes([f[0], f[1], f[2], f[3]]));
                    let low = |x: u64| {
                        let tail = &ib[(o + 4) as usize..];
                        tail.iter().zip(x.to_le_bytes()).all(|(&b, x)| b == x)
                    };
                    (o > 0 && v == disp && imm.is_none_or(|x| low(x.value))).then_some(o)
                })
            };
            let mut defined = None;
            for op in ops {
                match op {
                    Operand::Memory(m) if m.is_rip_relative() && m.displacement_size == 4 => {
                        let target = pc_next + m.displacement;
                        let Some(o) = disp_at(m.displacement) else {
                            continue;
                        };
                        if i.mnemonic() == Mnemonic::Lea
                            && target == 0
                            && let Some(Operand::Register(r)) = ops.first()
                            && r.class() == RegisterClass::Gpr64
                        {
                            base |= 1 << (r.index() & 31);
                            defined = Some(r.index());
                        }
                        let outside = target < i64::from(p.rva) || target >= i64::from(p.end());
                        if outside
                            && let Some((t, c)) =
                                u32::try_from(target).ok().and_then(|t| self.value_of(t))
                        {
                            out.push(Self::record(
                                amd64::REL32 + u16::try_from(n - o - 4).unwrap_or(0),
                                p.rva + at + o,
                                t,
                                operand_confidence.max(c),
                                Source::Operand,
                            ));
                        }
                    }
                    Operand::Memory(m)
                        if !m.is_rip_relative()
                            && m.displacement_size == 4
                            && base != 0
                            && (m.base.is_some_and(|r| base & (1 << (r.index() & 31)) != 0)
                                || (m.scale == 1
                                    && m.index
                                        .is_some_and(|r| base & (1 << (r.index() & 31)) != 0))) =>
                    {
                        let Ok(t) = u32::try_from(m.displacement) else {
                            continue;
                        };
                        let Some(o) = disp_at(m.displacement) else {
                            continue;
                        };
                        // (Below the first section: an offset into the
                        // headers, a field of the image's own.)
                        let first = layout.outputs.first().map_or(0, |o| o.rva);
                        if t < first || i64::from(t) >= size_of_image {
                            continue;
                        }
                        let Some((named, _)) = self.target_of(t) else {
                            continue;
                        };
                        out.push(Self::record(
                            amd64::ADDR32NB,
                            p.rva + at + o,
                            named,
                            Confidence::Likely,
                            Source::ImageBaseOperand,
                        ));
                        // A switch table: words, each an RVA in this
                        // piece's code before the table; or an index
                        // table of bytes.
                        if t > p.rva + at {
                            if !tables.contains(&t) {
                                tables.push(t);
                            }
                            if m.scale == 4 {
                                let mut e = t;
                                while let Some(w) = self.read32(e) {
                                    if w < p.rva
                                        || w >= t.min(p.end())
                                        || (e != t && tables.contains(&e))
                                    {
                                        break;
                                    }
                                    // (A case: its label, the place itself.)
                                    let Some((_, _)) = self.target_of(w) else {
                                        break;
                                    };
                                    let named = w;
                                    out.push(Self::record(
                                        amd64::ADDR32NB,
                                        e,
                                        named,
                                        Confidence::Likely,
                                        Source::SwitchTable,
                                    ));
                                    e += 4;
                                }
                            }
                        }
                    }
                    Operand::Relative(r) => {
                        let target = i64::try_from(r.target(u64::try_from(pc_next).unwrap_or(0)))
                            .unwrap_or(-1);
                        let outside = target < i64::from(p.rva) || target >= i64::from(p.end());
                        if !outside {
                            continue;
                        }
                        let field = ib.get((n as usize).saturating_sub(4)..);
                        let rel32 = n >= 5
                            && field.is_some_and(|f| {
                                i64::from(i32::from_le_bytes([f[0], f[1], f[2], f[3]])) + pc_next
                                    == target
                            });
                        let named = u32::try_from(target).ok().and_then(|t| self.entry_of(t));
                        if rel32 && let Some((t, c)) = named {
                            out.push(Self::record(
                                amd64::REL32,
                                p.rva + next - 4,
                                t,
                                operand_confidence.max(c),
                                Source::Operand,
                            ));
                        } else if code {
                            short += 1;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(t) = self.tls
                && code
            {
                self.thread_locals_x86(&i, ops, ib, p.rva + at, &disp_at, t, &mut tls, &mut out);
            }
            // (A register written isn't the image's address any more.)
            if let Some(Operand::Register(r)) = ops.first()
                && gpr(*r)
                && defined != Some(r.index())
            {
                base &= !(1 << (r.index() & 31));
            }
            at = next;
        }
        // Each table, to the next anchor: data.
        let mut spans = Vec::new();
        for &t in &tables {
            if t >= p.rva && t < p.rva + len {
                let to = next_anchor(t - p.rva);
                spans.push((t, p.rva + to));
            }
        }
        spans.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::new();
        for (a, b) in spans {
            match merged.last_mut() {
                Some(last) if a <= last.1 => last.1 = last.1.max(b),
                _ => merged.push((a, b)),
            }
        }
        (out, merged, short)
    }

    /// x86 piece `k` decoded: its relative branches and calls that leave
    /// it, its thread-locals' offsets, and its switch tables (an
    /// operand's absolute address in the piece after the instruction: a
    /// table of cases, or of their indices), data to the next anchor or the
    /// first of `labels` after it (the places absolute addresses name in
    /// code, sorted: MSVC's tables are followed by cases, or another
    /// function). (Its absolute addresses are the base relocations'.)
    fn sweep_x86(&self, k: usize, labels: &[u32]) -> (Vec<Inferred>, Vec<(u32, u32)>, u32) {
        use turbonop_x86::{Mode, Operand, decode};
        let layout = self.layout;
        let p = layout.pieces[k];
        let code = layout.is_code(&p);
        let bytes = layout.held(&p);
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        // (A piece running past the top of the address space is no code.)
        if p.rva.checked_add(len).is_none() {
            return (Vec::new(), Vec::new(), 0);
        }
        let anchors = self.anchors(k);
        let operand_confidence = if code {
            Confidence::Certain
        } else {
            Confidence::Likely
        };
        let base = self.base & 0xFFFF_FFFF;
        let mut out = Vec::new();
        let mut tables: Vec<u32> = Vec::new();
        let mut short = 0;
        // Thread-locals' registers, as x64's.
        let mut tls = TlsRegisters::default();
        let mut at = 0u32;
        let next_anchor = |at: u32| -> u32 {
            let i = anchors.partition_point(|&a| a <= at);
            anchors.get(i).copied().unwrap_or(len).min(len)
        };
        // Branches' targets in the piece, as offsets.
        let mut targets: BTreeSet<u32> = BTreeSet::new();
        // (A table's end: the next anchor, the next label in code, or the
        // next branch's target.)
        let table_end = |at: u32, targets: &BTreeSet<u32>| -> u32 {
            let i = labels.partition_point(|&l| l <= p.rva + at);
            let label = labels.get(i).map_or(len, |&l| l.saturating_sub(p.rva));
            let target = targets.range(at + 1..).next().copied().unwrap_or(len);
            next_anchor(at).min(label).min(target)
        };
        while at < len {
            if tables.contains(&(p.rva + at)) {
                at = table_end(at, &targets);
                tls = TlsRegisters::default();
                continue;
            }
            let end = next_anchor(at);
            if anchors.binary_search(&at).is_ok() {
                tls = TlsRegisters::default();
            }
            let Ok(i) = decode(&bytes[at as usize..end as usize], Mode::Bits32) else {
                at += 1;
                tls = TlsRegisters::default();
                continue;
            };
            let n = u32::try_from(i.len()).unwrap_or(1).max(1);
            let next = at + n;
            let pc_next = i64::from(p.rva + next);
            let ib = &bytes[at as usize..next as usize];
            let ops = i.operands();
            let ops = ops.as_slice();
            for op in ops {
                match op {
                    Operand::Memory(m) if m.displacement_size == 4 && m.segment.is_none() => {
                        let Some(t) = u64::try_from(m.displacement.rem_euclid(1 << 32))
                            .ok()
                            .and_then(|d| d.checked_sub(base))
                            .and_then(|t| u32::try_from(t).ok())
                        else {
                            continue;
                        };
                        if t > p.rva + at && t < p.rva + len && !tables.contains(&t) {
                            tables.push(t);
                        }
                    }
                    Operand::Relative(r) => {
                        let target = i64::try_from(r.target(u64::try_from(pc_next).unwrap_or(0)))
                            .unwrap_or(-1);
                        let outside = target < i64::from(p.rva) || target >= i64::from(p.end());
                        if !outside {
                            if let Ok(t) = u32::try_from(target - i64::from(p.rva)) {
                                targets.insert(t);
                            }
                            continue;
                        }
                        let field = ib.get((n as usize).saturating_sub(4)..);
                        let rel32 = n >= 5
                            && field.is_some_and(|f| {
                                i64::from(i32::from_le_bytes([f[0], f[1], f[2], f[3]])) + pc_next
                                    == target
                            });
                        let named = u32::try_from(target).ok().and_then(|t| self.entry_of(t));
                        if rel32 && let Some((t, c)) = named {
                            out.push(Self::record(
                                i386::REL32,
                                p.rva + next - 4,
                                t,
                                operand_confidence.max(c),
                                Source::Operand,
                            ));
                        } else if code {
                            short += 1;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(t) = self.tls
                && code
            {
                // (A displacement's field: 4 bytes before the immediate
                // after it, if any.)
                let imm = ops.iter().find_map(|o| match o {
                    Operand::Immediate(x) => Some(*x),
                    _ => None,
                });
                let disp_at = |disp: i64| -> Option<u32> {
                    let tails: &[u32] = if imm.is_some() { &[1, 2, 4] } else { &[0] };
                    tails.iter().find_map(|&t| {
                        let o = n.checked_sub(4 + t)?;
                        let f = ib.get(o as usize..o as usize + 4)?;
                        let v = i64::from(i32::from_le_bytes([f[0], f[1], f[2], f[3]]));
                        let low = |x: u64| {
                            let tail = &ib[(o + 4) as usize..];
                            tail.iter().zip(x.to_le_bytes()).all(|(&b, x)| b == x)
                        };
                        (o > 0 && v == disp && imm.is_none_or(|x| low(x.value))).then_some(o)
                    })
                };
                self.thread_locals_x86(&i, ops, ib, p.rva + at, &disp_at, t, &mut tls, &mut out);
            }
            at = next;
        }
        // Each table, to the next anchor: data.
        let mut spans = Vec::new();
        for &t in &tables {
            let to = table_end(t - p.rva, &targets);
            spans.push((t, p.rva + to));
        }
        spans.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::new();
        for (a, b) in spans {
            match merged.last_mut() {
                Some(last) if a <= last.1 => last.1 = last.1.max(b),
                _ => merged.push((a, b)),
            }
        }
        (out, merged, short)
    }

    /// x64's and x86's thread-locals: what instruction `i` (at `rva`, its
    /// bytes `ib`) tells of the registers `tls` tracks, and a `SECREL`
    /// record for an offset it adds to this image's TLS block.
    ///
    /// MSVC reads a thread-local as `mov eax, [_tls_index]`, `mov rcx,
    /// gs:[58h]`, `mov rcx, [rcx + rax*8]` (x86: `mov ecx, fs:[2Ch]`,
    /// `mov ecx, [ecx + eax*4]`), then `[rcx + offset]`, the offset a
    /// displacement or a register loaded with `mov r32, imm32`.
    #[allow(clippy::too_many_arguments)]
    fn thread_locals_x86(
        &self,
        i: &turbonop_x86::EncodedInstruction,
        ops: &[turbonop_x86::Operand],
        ib: &[u8],
        rva: u32,
        disp_at: &dyn Fn(i64) -> Option<u32>,
        t: Tls,
        tls: &mut TlsRegisters,
        out: &mut Vec<Inferred>,
    ) {
        use turbonop_x86::{Mnemonic, Operand, RegisterClass};
        let bit = |r: turbonop_x86::Register| 1u32 << (r.index() & 31);
        let gpr = |r: &turbonop_x86::Register| {
            matches!(r.class(), RegisterClass::Gpr64 | RegisterClass::Gpr32)
        };
        let n = u32::try_from(ib.len()).unwrap_or(0);
        let x86 = self.machine == Machine::I386;
        // (The thread's array of blocks: x64's `gs:[58h]`, x86's
        // `fs:[2Ch]`; each entry's size.)
        let (segment, array, entry) = if x86 { (4, 0x2C, 4) } else { (5, 0x58, 8) };
        // (`[_tls_index]`: x64's RIP-relative, x86's absolute.)
        let index_at = |m: &turbonop_x86::Memory| {
            if x86 {
                m.base.is_none()
                    && m.index.is_none()
                    && m.segment.is_none()
                    && u64::try_from(m.displacement.rem_euclid(1 << 32))
                        .ok()
                        .and_then(|d| d.checked_sub(self.base & 0xFFFF_FFFF))
                        == Some(u64::from(t.index))
            } else {
                m.is_rip_relative() && i64::from(rva + n) + m.displacement == i64::from(t.index)
            }
        };
        let kind = if x86 { i386::SECREL } else { amd64::SECREL };
        let mut emit = |site: u32, value: u32| {
            if value < t.size
                && let Some((target, _)) = self.target_of(t.start + value)
            {
                out.push(Self::record(
                    kind,
                    site,
                    target,
                    Confidence::Likely,
                    Source::ThreadLocal,
                ));
            }
        };
        // Uses: an offset added to the block.
        for op in ops {
            let Operand::Memory(m) = op else { continue };
            if m.is_rip_relative() || m.segment.is_some() {
                continue;
            }
            let in_block =
                |r: Option<turbonop_x86::Register>| r.is_some_and(|r| tls.block & bit(r) != 0);
            let offset_in = |r: Option<turbonop_x86::Register>| {
                r.and_then(|r| tls.offsets[usize::from(r.index() & 31)])
            };
            if m.scale == 1 {
                for (b, x) in [(m.base, m.index), (m.index, m.base)] {
                    if in_block(b)
                        && let Some((site, value)) = offset_in(x)
                    {
                        emit(site, value);
                    }
                }
            }
            if in_block(m.base)
                && m.displacement_size == 4
                && let Ok(value) = u32::try_from(m.displacement)
                && let Some(o) = disp_at(m.displacement)
            {
                emit(rva + o, value);
            }
        }
        // Definitions.
        let mut defined: Option<(u8, u8)> = None; // (register, what)
        if i.mnemonic() == Mnemonic::Mov
            && let [Operand::Register(d), source] = ops
            && gpr(d)
        {
            match source {
                Operand::Memory(m) if index_at(m) => {
                    defined = Some((d.index(), 0));
                }
                Operand::Memory(m)
                    if m.segment.is_some_and(|s| {
                        s.class() == RegisterClass::Segment && s.index() == segment
                    }) && m.base.is_none()
                        && m.index.is_none()
                        && m.displacement == array =>
                {
                    defined = Some((d.index(), 1));
                }
                // (An executable's index is 0, which LTCG knows: `[rax]`.)
                Operand::Memory(m)
                    if m.displacement == 0
                        && m.base.is_some_and(|b| tls.array & bit(b) != 0)
                        && match m.index {
                            Some(x) => m.scale == entry && tls.index & bit(x) != 0,
                            None => true,
                        } =>
                {
                    defined = Some((d.index(), 2));
                }
                Operand::Immediate(x)
                    if d.class() == RegisterClass::Gpr32
                        && n >= 5
                        && let Ok(value) = u32::try_from(x.value)
                        && ib[(n - 4) as usize..] == value.to_le_bytes()
                        && value < t.size =>
                {
                    defined = Some((d.index(), 3));
                    let k = usize::from(d.index() & 31);
                    tls.clear(k);
                    tls.offsets[k] = Some((rva + n - 4, value));
                }
                _ => {}
            }
        }
        // What it writes isn't what it was; a call writes the volatile
        // registers.
        let mut written: u32 = 0;
        for r in i.written_registers().registers() {
            if gpr(&r) || r.class() == RegisterClass::Gpr16 || r.class() == RegisterClass::Gpr8 {
                written |= bit(r);
            }
        }
        if i.mnemonic() == Mnemonic::Call {
            // x64: rax, rcx, rdx, r8-r11; x86: eax, ecx, edx.
            written |= if x86 { 0b111 } else { 0b1111_0000_0111 };
        }
        for k in 0..32 {
            if written & (1 << k) != 0 && defined.is_none_or(|(d, _)| usize::from(d & 31) != k) {
                tls.clear(k);
            }
        }
        if let Some((d, what)) = defined {
            let k = usize::from(d & 31);
            if what != 3 {
                tls.clear(k);
            }
            match what {
                0 => tls.index |= 1 << k,
                1 => tls.array |= 1 << k,
                2 => tls.block |= 1 << k,
                _ => {}
            }
        }
    }

    /// ARM64's thread-locals: what word `w` at `pc` tells of the
    /// registers `tls` tracks, and `SECREL` records for the offset it adds
    /// to this image's TLS block: `ldr x8, [x18, #58h]`, `ldr x8, [x8, w9,
    /// uxtw #3]` (or `[x8]`, an executable's), then `add x8, x8,
    /// #hi, lsl #12` (`SECREL_HIGH12A`) and `add` or a load or store
    /// with `#lo` (`SECREL_LOW12A`, `SECREL_LOW12L`).
    fn thread_locals_arm64(
        &self,
        w: u32,
        pc: u32,
        t: Tls,
        tls: &mut Arm64Tls,
        out: &mut Vec<Inferred>,
    ) {
        use turbonop_arm64::Register;
        let rd = w & 0x1F;
        let rn = (w >> 5) & 0x1F;
        let bit = |r: u32| 1u32 << (r & 31);
        let in_block = tls.block & bit(rn) != 0 && rn != 31;
        let high = if rn == 31 {
            None
        } else {
            tls.high[rn as usize]
        };
        let mut emit = |site: u32, kind: u16, value: u32| {
            if value < t.size
                && let Some((target, _)) = self.target_of(t.start + value)
            {
                out.push(Self::record(
                    kind,
                    site,
                    target,
                    Confidence::Likely,
                    Source::ThreadLocal,
                ));
            }
        };
        // What it defines: (register, array / block / high, the high
        // part's site and value).
        type Defined = (u32, u8, Option<(u32, u32)>);
        let mut defined: Option<Defined> = None;
        // (MSVC takes a thread-local's offset alone from a register it
        // zeroed: `mov x8, #0`, `add x8, x8, #hi, lsl #12`, `add x21, x8,
        // #lo`.)
        let in_block = in_block || (tls.zero & bit(rn) != 0 && rn != 31);
        if w & 0xFFC0_0000 == 0x9140_0000 && in_block {
            // add xd, xn, #imm, lsl #12
            defined = Some((rd, 2, Some((pc, ((w >> 10) & 0xFFF) << 12))));
        } else if w & 0xFFC0_0000 == 0x9100_0000 && (in_block || high.is_some()) {
            let hi = high.map_or(0, |h| h.1);
            let value = hi + ((w >> 10) & 0xFFF);
            if let Some((site, _)) = high {
                emit(site, arm64::SECREL_HIGH12A, value);
            }
            emit(pc, arm64::SECREL_LOW12A, value);
        } else if w & 0x3B00_0000 == 0x3900_0000 && (in_block || high.is_some()) {
            let size = w >> 30;
            let simd = w & 0x0400_0000 != 0;
            let scale = if simd && size == 0 && (w >> 23) & 1 == 1 {
                4
            } else {
                size
            };
            let hi = high.map_or(0, |h| h.1);
            let value = hi + (((w >> 10) & 0xFFF) << scale);
            if let Some((site, _)) = high {
                emit(site, arm64::SECREL_HIGH12A, value);
            }
            emit(pc, arm64::SECREL_LOW12L, value);
        } else if w & 0xFFFF_FFE0 == 0xD280_0000 {
            // mov xd, #0
            defined = Some((rd, 3, None));
        } else if w & 0xFFFF_FC00 == 0xF940_2C00 && rn == 18 {
            // ldr xd, [x18, #0x58]
            defined = Some((rd, 0, None));
        } else if tls.array & bit(rn) != 0
            && rn != 31
            && (w & 0xFFE0_0C00 == 0xF860_0800 && (w >> 12) & 1 == 1
                || w & 0xFFFF_FC00 == 0xF940_0000)
        {
            // ldr xd, [xn, xm/wm, (lsl|uxtw) #3], or ldr xd, [xn]
            defined = Some((rd, 1, None));
        }
        if let Ok(i) = turbonop_arm64::decode(w) {
            let written = i.written_registers();
            for r in 0..31u32 {
                if written.contains(Register::X(u8::try_from(r).unwrap_or(0)))
                    && defined.is_none_or(|d| d.0 != r)
                {
                    tls.clear(r);
                }
            }
        }
        if w & 0xFC00_0000 == 0x9400_0000 || w & 0xFFFF_FC1F == 0xD63F_0000 {
            *tls = Arm64Tls::default();
        }
        if let Some((r, what, h)) = defined
            && r != 31
        {
            tls.clear(r);
            match what {
                0 => tls.array |= bit(r),
                1 => tls.block |= bit(r),
                3 => tls.zero |= bit(r),
                _ => tls.high[r as usize] = h,
            }
        }
    }

    /// ARM64 piece `k` decoded: its words the flow of control reaches.
    fn sweep_arm64(&self, k: usize) -> (Vec<Inferred>, Vec<(u32, u32)>, u32) {
        let layout = self.layout;
        let p = layout.pieces[k];
        let code = layout.is_code(&p);
        let bytes = layout.held(&p);
        // (A piece running past the top of the address space is no code.)
        if u32::try_from(bytes.len())
            .ok()
            .and_then(|len| p.rva.checked_add(len))
            .is_none()
        {
            return (Vec::new(), Vec::new(), 0);
        }
        let words: Vec<u32> = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_le_bytes(*w))
            .collect();
        let anchors = self.anchors(k);
        let reached = arm64_reached(bytes, &anchors);
        let confidence = if code {
            Confidence::Certain
        } else {
            Confidence::Likely
        };
        let sext = |v: u32, bits: u32| -> i64 {
            let v = i64::from(v);
            if v & (1 << (bits - 1)) != 0 {
                v - (1 << bits)
            } else {
                v
            }
        };
        // Where branches in the piece go: blocks start there.
        let mut targets: BTreeSet<usize> = BTreeSet::new();
        for (j, &w) in words.iter().enumerate() {
            if let Some((_, words_off)) = branch(w) {
                let t = i64::try_from(j).unwrap_or(0) + words_off;
                if let Ok(t) = usize::try_from(t) {
                    targets.insert(t);
                }
            }
        }
        let mut out = Vec::new();
        let inside = |t: i64| t >= i64::from(p.rva) && t < i64::from(p.end());
        // (Words a literal load reads are data; words the flow of control
        // doesn't reach from the piece's start or its symbols are read
        // too, but what they hold is only likely.)
        let pools = literal_loads(bytes);
        let pooled = |j: usize| {
            let at = 4 * u32::try_from(j).unwrap_or(0);
            pools.iter().any(|&(from, to)| from <= at && at < to)
        };
        // Each completion's page and its first `ADRP`, as found.
        let mut completed_by: BTreeMap<usize, (u32, u32)> = BTreeMap::new();
        let mut tls = Arm64Tls::default();
        for (j, &w) in words.iter().enumerate() {
            let confidence = if reached.get(j).copied().unwrap_or(false) {
                confidence
            } else if w == 0 || pooled(j) {
                continue;
            } else {
                Confidence::Likely
            };
            let pc = p.rva + 4 * u32::try_from(j).unwrap_or(0);
            if let Some((kind, words_off)) = branch(w) {
                let t = i64::from(pc) + 4 * words_off;
                if !inside(t)
                    && let Some((t, c)) = u32::try_from(t).ok().and_then(|t| self.entry_of(t))
                {
                    out.push(Self::record(
                        kind,
                        pc,
                        t,
                        confidence.max(c),
                        Source::Operand,
                    ));
                }
            } else if w & 0x9F00_0000 == 0x1000_0000 {
                // ADR.
                let imm = ((w >> 5) & 0x7_FFFF) << 2 | ((w >> 29) & 3);
                let t = i64::from(pc) + sext(imm, 21);
                if !inside(t)
                    && let Some((t, c)) = u32::try_from(t).ok().and_then(|t| self.value_of(t))
                {
                    out.push(Self::record(
                        arm64::REL21,
                        pc,
                        t,
                        confidence.max(c),
                        Source::Operand,
                    ));
                }
            } else if w & 0x9F00_0000 == 0x9000_0000 {
                // ADRP, and the instructions that complete it (an `ADD`
                // or a load or store from its register, or from a copy
                // of it), wherever the flow of control takes it.
                let page = adrp_page(w, pc);
                let mut first: Option<(u32, Confidence)> = None;
                let mut straight: Option<(u32, Confidence)> = None;
                for c in adrp_completions(&words, j, &targets, &anchors) {
                    let upc = p.rva + 4 * u32::try_from(c.word).unwrap_or(0);
                    let Some((target, named)) = self.value_of(page.wrapping_add(c.low)) else {
                        continue;
                    };
                    let shared = completed_by
                        .get(&c.word)
                        .is_some_and(|&(other, _)| other != page);
                    let confidence = if c.across || shared {
                        Confidence::Likely
                    } else {
                        confidence.max(named)
                    };
                    completed_by.entry(c.word).or_insert((page, upc));
                    // (The ADRP names what its first completion on its
                    // own path names, else its first.)
                    if !c.across && straight.is_none() {
                        straight = Some((target, confidence));
                    }
                    first.get_or_insert((target, confidence));
                    out.push(Self::record(
                        c.kind,
                        upc,
                        target,
                        confidence,
                        Source::Operand,
                    ));
                }
                let (target, c) = match straight.or(first) {
                    Some(t) => t,
                    None => (page, Confidence::Likely),
                };
                if i64::from(target) <= i64::from(layout.size_of_image) {
                    out.push(Self::record(
                        arm64::PAGEBASE_REL21,
                        pc,
                        target,
                        c,
                        Source::Operand,
                    ));
                }
            }
            if let Some(t) = self.tls
                && code
                && reached.get(j).copied().unwrap_or(false)
            {
                if targets.contains(&j) || anchors.contains(&(4 * u32::try_from(j).unwrap_or(0))) {
                    tls = Arm64Tls::default();
                }
                self.thread_locals_arm64(w, pc, t, &mut tls, &mut out);
            }
        }
        (out, Vec::new(), 0)
    }
}

/// The shapes of LLVM's x64 jump tables in the code `bytes` at `rva`, as
/// inference finds them (`llvm_jump_tables`): each indirect jump's
/// offset in `bytes`, its table's RVA, and its entries. None where the
/// code doesn't decode.
#[must_use]
pub fn jump_table_shapes(bytes: &[u8], rva: u32) -> Vec<(usize, u32, u32)> {
    llvm_jump_tables(bytes, rva)
        .map(|s| s.1)
        .unwrap_or_default()
}

/// LLVM's jump tables' shapes in x64 code `bytes` at `rva`:
///
/// ```text
/// cmp   index, N        ; the bound: N + 1 entries (`jae`: N), or
/// ja    default         ; `and index, M`: M + 1
/// lea   table, [rip + T]
/// movsxd target, dword ptr [table + index*4]
/// add   target, table
/// jmp   target
/// ```
///
/// in one run of code that no branch enters after the bound's check or
/// the `lea` (so both hold at the jump), with other instructions between
/// them that transfer no control and write only their first operand's
/// register, never one the shape still needs (`movzx` of the index's own
/// low bits only makes it smaller). Each jump's offset, its table's RVA,
/// and its entries, with which offsets start instructions; `None` where
/// the code doesn't decode.
#[allow(clippy::too_many_lines)]
#[allow(clippy::type_complexity)]
fn llvm_jump_tables(bytes: &[u8], rva: u32) -> Option<(Vec<bool>, Vec<(usize, u32, u32)>)> {
    use turbonop_x86::{Mnemonic, Mode, Operand, RegisterClass, decode};
    // Each instruction: its offset, length, mnemonic, and operands.
    let mut list = Vec::new();
    let mut at = 0usize;
    let mut starts = vec![false; bytes.len() + 1];
    let mut targets = vec![false; bytes.len() + 1];
    let mut jumps = Vec::new();
    while at < bytes.len() {
        let Ok(i) = decode(&bytes[at..], Mode::Bits64) else {
            // (Where decoding fails, nothing here is known.)
            return None;
        };
        let n = i.len().max(1);
        starts[at] = true;
        let ops = i.operands();
        let ops = ops.as_slice().to_vec();
        for op in &ops {
            if let Operand::Relative(r) = op
                && let Ok(t) = usize::try_from(r.target((at + n) as u64))
                && t < targets.len()
            {
                targets[t] = true;
            }
        }
        if i.mnemonic() == Mnemonic::Jmp && matches!(ops.as_slice(), [Operand::Register(_)]) {
            jumps.push(list.len());
        }
        list.push((at, n, i.mnemonic(), ops));
        at += n;
    }
    let gpr64 = |o: &Operand| match o {
        Operand::Register(r) if r.class() == RegisterClass::Gpr64 => Some(r.index()),
        _ => None,
    };
    let gpr = |o: &Operand| match o {
        Operand::Register(r)
            if matches!(r.class(), RegisterClass::Gpr64 | RegisterClass::Gpr32) =>
        {
            Some(r.index())
        }
        _ => None,
    };
    // An instruction that may stand between the pattern's: no control
    // transfer, and nothing written but its first operand's register
    // (if that's a register).
    let plain = |m: Mnemonic| {
        matches!(
            m,
            Mnemonic::Mov
                | Mnemonic::Movzx
                | Mnemonic::Movsx
                | Mnemonic::Movsxd
                | Mnemonic::Lea
                | Mnemonic::Add
                | Mnemonic::Sub
                | Mnemonic::And
                | Mnemonic::Or
                | Mnemonic::Xor
                | Mnemonic::Shl
                | Mnemonic::Shr
                | Mnemonic::Sar
                | Mnemonic::Inc
                | Mnemonic::Dec
                | Mnemonic::Neg
                | Mnemonic::Not
                | Mnemonic::Cmp
                | Mnemonic::Test
        )
    };
    // The register an instruction writes, if any (of a plain one).
    let written = |(_, _, m, ops): &(usize, usize, Mnemonic, Vec<Operand>)| match (m, ops.first()) {
        (Mnemonic::Cmp | Mnemonic::Test, _) => None,
        (_, Some(Operand::Register(r))) => Some(r.index()),
        _ => None,
    };
    let mut shapes = Vec::new();
    for j in jumps {
        let jmp = &list[j];
        let Some(target) = gpr64(&jmp.3[0]) else {
            continue;
        };
        // Back from the jump: `add target, table`, then the load,
        // through plain instructions that leave what's needed alone.
        let mut i = j;
        let mut table = None;
        let mut load = None;
        while let Some(h) = i.checked_sub(1) {
            i = h;
            let ins = &list[i];
            if let Some(table) = table
                && let (Mnemonic::Movsxd, [d, Operand::Memory(m)]) = (ins.2, ins.3.as_slice())
                && gpr64(d) == Some(target)
            {
                load = Some((i, table, *m));
                break;
            }
            if !plain(ins.2) {
                break;
            }
            if table.is_none()
                && let (Mnemonic::Add, [a, b]) = (ins.2, ins.3.as_slice())
                && gpr64(a) == Some(target)
                && let Some(b) = gpr64(b)
                && b != target
            {
                table = Some(b);
                continue;
            }
            let w = written(ins);
            if w == Some(target) || (w.is_some() && w == table) {
                break;
            }
        }
        // movsxd target, dword ptr [table + index*4]
        let Some((l, table, m)) = load else {
            continue;
        };
        if m.base.map(turbonop_x86::Register::index) != Some(table)
            || m.base.is_some_and(|r| r.class() != RegisterClass::Gpr64)
            || m.scale != 4
            || m.displacement != 0
            || m.segment.is_some()
        {
            continue;
        }
        let Some(index) = m
            .index
            .filter(|r| r.class() == RegisterClass::Gpr64)
            .map(turbonop_x86::Register::index)
        else {
            continue;
        };
        if index == table {
            continue;
        }
        // Back from the load: `lea table, [rip + T]`, and the bound on
        // the index (`cmp index, N` then `ja`/`jae` default, or `and
        // index, mask`), through plain instructions that leave the
        // index (and the table, until its `lea`) alone.
        let mut lea = None;
        let mut bound = None;
        let mut i = l;
        while lea.is_none() || bound.is_none() {
            let Some(h) = i.checked_sub(1) else {
                break;
            };
            i = h;
            let ins = &list[i];
            if lea.is_none()
                && let (Mnemonic::Lea, [d, Operand::Memory(m)]) = (ins.2, ins.3.as_slice())
                && gpr64(d) == Some(table)
                && m.is_rip_relative()
            {
                lea = Some((i, i64::from(rva) + (ins.0 + ins.1) as i64 + m.displacement));
                continue;
            }
            if bound.is_none()
                && matches!(ins.2, Mnemonic::Ja | Mnemonic::Jae)
                && let Some(c) = i.checked_sub(1)
                && let (Mnemonic::Cmp, [x, Operand::Immediate(n)]) =
                    (list[c].2, list[c].3.as_slice())
                && gpr(x) == Some(index)
                && let Ok(n) = u32::try_from(n.value)
            {
                let count = if ins.2 == Mnemonic::Ja {
                    n.checked_add(1)
                } else {
                    Some(n)
                };
                bound = Some((c, count));
                i = c;
                continue;
            }
            if bound.is_none()
                && let (Mnemonic::And, [x, Operand::Immediate(n)]) = (ins.2, ins.3.as_slice())
                && gpr(x) == Some(index)
                && let Ok(n) = u32::try_from(n.value)
            {
                bound = Some((i, n.checked_add(1)));
                continue;
            }
            // (`movzx index, index's low byte or word` only makes it
            // smaller.)
            if let (Mnemonic::Movzx, [Operand::Register(d), Operand::Register(r)]) =
                (ins.2, ins.3.as_slice())
                && d.index() == index
                && r.index() == index
            {
                continue;
            }
            if !plain(ins.2) {
                break;
            }
            let w = written(ins);
            if w.is_some()
                && ((bound.is_none() && w == Some(index)) || (lea.is_none() && w == Some(table)))
            {
                break;
            }
        }
        let (Some((lea, t)), Some((check, count))) = (lea, bound) else {
            continue;
        };
        let Ok(t) = u32::try_from(t) else {
            continue;
        };
        let Some(count) = count.filter(|&c| c > 0 && c <= 1 << 16) else {
            continue;
        };
        // (No branch enters after the bound's check or the table's
        // `lea`: both hold at the jump.)
        if list[lea.min(check) + 1..=j].iter().any(|e| targets[e.0]) {
            continue;
        }
        shapes.push((jmp.0, t, count));
    }
    Some((starts, shapes))
}

/// A completion of an ARM64 `ADRP`: its word, its type and the low
/// bits it adds, and whether the flow of control reached it from the
/// `ADRP` only through a branch or a place others may branch to.
#[derive(Clone, Copy, Debug)]
struct Completion {
    word: usize,
    kind: u16,
    low: u32,
    across: bool,
}

/// What completes the `ADRP` at word `j` of `words`: each `ADD` (no
/// shift) or load or store (unsigned offset) whose base is its register
/// or a copy of it (`mov`), along every path of the flow of control in
/// the piece from it until each register holding the page is written (a
/// call writes x0-x18 and x30), in the order a breadth-first walk finds
/// them. `targets` are the words branches in the piece go to, `anchors`
/// the offsets others may enter at.
fn adrp_completions(
    words: &[u32],
    j: usize,
    targets: &BTreeSet<usize>,
    anchors: &[u32],
) -> Vec<Completion> {
    use turbonop_arm64::Register;
    // (A walk that visits more than this gives up the rest.)
    const LIMIT: usize = 4096;
    let entered = |d: usize| {
        targets.contains(&d)
            || anchors
                .binary_search(&(4 * u32::try_from(d).unwrap_or(0)))
                .is_ok()
    };
    let register = words[j] & 0x1F;
    let mut out: Vec<Completion> = Vec::new();
    let mut seen: BTreeSet<(usize, u32)> = BTreeSet::new();
    let mut queue: alloc::collections::VecDeque<(usize, u32, bool)> =
        alloc::collections::VecDeque::new();
    queue.push_back((j + 1, 1 << register, false));
    let mut visits = 0;
    while let Some((d, held, across)) = queue.pop_front() {
        let Some(&u) = words.get(d) else { continue };
        let across = across || entered(d);
        if !seen.insert((d, held)) {
            continue;
        }
        visits += 1;
        if visits > LIMIT {
            break;
        }
        let rn = (u >> 5) & 0x1F;
        let from = held & (1 << rn) != 0 && rn != 31;
        let completion = if !from {
            None
        } else if u & 0xFFC0_0000 == 0x9100_0000 {
            Some((arm64::PAGEOFFSET_12A, (u >> 10) & 0xFFF))
        } else if u & 0x3B00_0000 == 0x3900_0000 {
            let size = u >> 30;
            let simd = u & 0x0400_0000 != 0;
            let scale = if simd && size == 0 && (u >> 23) & 1 == 1 {
                4
            } else {
                size
            };
            Some((arm64::PAGEOFFSET_12L, ((u >> 10) & 0xFFF) << scale))
        } else {
            None
        };
        if let Some((kind, low)) = completion
            && !out.iter().any(|c| c.word == d)
        {
            out.push(Completion {
                word: d,
                kind,
                low,
                across,
            });
        }
        // What holds the page after it.
        let mut after = held;
        let Ok(i) = turbonop_arm64::decode(u) else {
            continue;
        };
        let written = i.written_registers();
        for r in 0..31u8 {
            if written.contains(Register::X(r)) {
                after &= !(1 << r);
            }
        }
        // (`mov xd, xn`, which is `orr xd, xzr, xn`: a copy.)
        if u & 0xFFE0_FFE0 == 0xAA00_03E0 && held & (1 << ((u >> 16) & 0x1F)) != 0 {
            after |= 1 << (u & 0x1F);
        }
        let call = u & 0xFC00_0000 == 0x9400_0000 || u & 0xFFFF_FC1F == 0xD63F_0000;
        if call {
            after &= !0x4007_FFFF; // x0-x18, x30
        }
        if after == 0 {
            continue;
        }
        let here = i64::try_from(d).unwrap_or(0);
        let mut go = |t: i64, taken: bool| {
            if let Ok(t) = usize::try_from(t)
                && t < words.len()
            {
                queue.push_back((t, after, across || taken));
            }
        };
        if u & 0xFE00_0000 == 0xD600_0000 && !call {
            // BR, RET, ERET: nowhere we follow.
            continue;
        }
        match branch(u) {
            Some((arm64::BRANCH26, off)) if u & 0x8000_0000 == 0 => go(here + off, true),
            Some((arm64::BRANCH26, _)) => go(here + 1, false),
            Some((_, off)) => {
                go(here + 1, false);
                go(here + off, true);
            }
            None => go(here + 1, false),
        }
    }
    out
}

/// ARM64's thread-local code, as [`TlsRegisters`] tracks x64's: registers
/// holding the thread's array of TLS blocks (`[x18, #58h]`), this image's
/// block, and the block (or zero) plus a `SECREL_HIGH12A` part (its
/// field's RVA and value).
#[derive(Clone, Copy, Debug, Default)]
struct Arm64Tls {
    array: u32,
    block: u32,
    /// Registers `mov xd, #0` zeroed.
    zero: u32,
    high: [Option<(u32, u32)>; 32],
}

impl Arm64Tls {
    fn clear(&mut self, r: u32) {
        let keep = !(1u32 << (r & 31));
        self.array &= keep;
        self.block &= keep;
        self.zero &= keep;
        self.high[(r & 31) as usize] = None;
    }
}

/// Registers holding what code that reads a thread-local builds, by
/// register index.
#[derive(Clone, Copy, Debug, Default)]
struct TlsRegisters {
    /// `_tls_index`.
    index: u32,
    /// The thread's array of TLS blocks.
    array: u32,
    /// This image's TLS block.
    block: u32,
    /// An offset that may be a thread-local's: its field's RVA and value.
    offsets: [Option<(u32, u32)>; 32],
}

impl TlsRegisters {
    fn clear(&mut self, k: usize) {
        let keep = !(1u32 << (k & 31));
        self.index &= keep;
        self.array &= keep;
        self.block &= keep;
        self.offsets[k & 31] = None;
    }
}

/// An ARM64 direct branch's type and distance in words, if `w` is one.
fn branch(w: u32) -> Option<(u16, i64)> {
    let sext = |v: u32, bits: u32| -> i64 {
        let v = i64::from(v);
        if v & (1 << (bits - 1)) != 0 {
            v - (1 << bits)
        } else {
            v
        }
    };
    if w & 0x7C00_0000 == 0x1400_0000 {
        Some((arm64::BRANCH26, sext(w & 0x03FF_FFFF, 26)))
    } else if w & 0xFF00_0010 == 0x5400_0000 || w & 0x7E00_0000 == 0x3400_0000 {
        Some((arm64::BRANCH19, sext((w >> 5) & 0x7_FFFF, 19)))
    } else if w & 0x7E00_0000 == 0x3600_0000 {
        Some((arm64::BRANCH14, sext((w >> 5) & 0x3FFF, 14)))
    } else {
        None
    }
}

fn image_error(rva: u32, problem: ImageProblem) -> RaiseError {
    RaiseError::Image { rva, problem }
}

/// One line of a [`Score`]: tier A's references of one kind, and what the
/// inference made of them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScoreLine {
    /// The kind: the record type's class and the output section of its
    /// site.
    pub kind: alloc::string::String,
    /// Tier A's references of this kind.
    pub truth: u64,
    /// Found, with the same target and addend.
    pub same: u64,
    /// Found, pointing at the same place in the same piece, named by
    /// another target and addend.
    pub same_place: u64,
    /// Found, pointing at the same place but in another piece (a
    /// boundary's other side).
    pub other_piece: u64,
    /// Not a record, but a branch to a label in its own piece, as an
    /// object's branch within a section is.
    pub label: u64,
    /// Not found.
    pub missed: u64,
    /// Found with another type, or pointing elsewhere.
    pub wrong: u64,
}

/// Tiers B and C scored against tier A.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Score {
    /// Per kind of tier A reference.
    pub lines: Vec<ScoreLine>,
    /// Inferred references at sites where tier A has none, by source:
    /// branches excepted (below).
    pub false_positives: Vec<(Source, u64)>,
    /// Branches (and calls) from one piece to another where tier A has no
    /// record: within one of tier A's pieces, a branch to a label, but
    /// across a cut the inference made (tier C cuts code where tier A's
    /// contributions don't).
    pub branches_across_cuts: u64,
    /// Inferred references, by confidence: how many, and how many of
    /// those named tier A's target's place in its piece.
    pub by_confidence: Vec<(Confidence, u64, u64)>,
}

/// `inference`'s references scored against `truth` (tier A's, from
/// [`references`](super::references)), on the image `data`.
///
/// # Errors
///
/// The inference's references don't raise (as [`raise`](super::raise)).
pub fn score<'data>(
    data: &'data [u8],
    truth: &[ImageReference],
    inference: &Inference<'data>,
) -> Result<Score, RaiseError> {
    let file = ImageFile::parse(data)?;
    let image = model::Image::parse(data)?;
    let machine = Machine(image.headers.machine);
    let records = inference.records();
    let layout = Layout::new(&image, &file, &inference.debug, Some(&records))?;
    let found = inferred_references(data, inference)?;
    let section_name = |rva: u32| -> alloc::string::String {
        image
            .sections
            .iter()
            .find(|s| s.virtual_address <= rva && rva < s.virtual_address + s.extent())
            .map(|s| {
                let n = &s.name[..s.name.iter().position(|&b| b == 0).unwrap_or(8)];
                alloc::string::String::from_utf8_lossy(n).into_owned()
            })
            .unwrap_or_default()
    };
    let class = |r: &ImageReference| -> &'static str {
        if r.table {
            return "table";
        }
        if machine == Machine::I386 {
            return match r.kind {
                i386::DIR32 => "absolute",
                i386::DIR32NB => "image-relative",
                i386::REL32 => "PC-relative",
                _ => "section",
            };
        }
        let (a64, a32, nb) = if machine == Machine::AMD64 {
            (amd64::ADDR64, amd64::ADDR32, amd64::ADDR32NB)
        } else {
            (arm64::ADDR64, arm64::ADDR32, arm64::ADDR32NB)
        };
        match r.kind {
            k if k == a64 || k == a32 => "absolute",
            k if k == nb => "image-relative",
            k if machine == Machine::AMD64 && (amd64::REL32..=amd64::REL32_5).contains(&k) => {
                "PC-relative"
            }
            arm64::BRANCH26 | arm64::BRANCH19 | arm64::BRANCH14 if machine == Machine::ARM64 => {
                "branch"
            }
            arm64::PAGEBASE_REL21
            | arm64::PAGEOFFSET_12A
            | arm64::PAGEOFFSET_12L
            | arm64::REL21
                if machine == Machine::ARM64 =>
            {
                "page"
            }
            _ => "section",
        }
    };
    let point = |r: &ImageReference| i64::from(r.target) + r.addend;
    let piece_of = |rva: i64| -> Option<usize> {
        let rva = u32::try_from(rva).ok()?;
        layout.place(rva).map(|p| p.0)
    };
    let mut lines: BTreeMap<alloc::string::String, ScoreLine> = BTreeMap::new();
    let by_site: BTreeMap<u32, &ImageReference> = found.iter().map(|r| (r.site, r)).collect();
    let truth_sites: BTreeSet<u32> = truth.iter().map(|r| r.site).collect();
    for t in truth {
        let kind = alloc::format!("{} @ {}", class(t), section_name(t.site));
        let line = lines.entry(kind.clone()).or_insert_with(|| ScoreLine {
            kind,
            ..ScoreLine::default()
        });
        line.truth += 1;
        match by_site.get(&t.site) {
            // (A table's reference is a record's with no type.)
            Some(f) if (f.kind == t.kind || f.table || t.table) && f.relation == t.relation => {
                if f.target == t.target && f.addend == t.addend {
                    line.same += 1;
                } else if point(f) == point(t) {
                    // (Which piece each names: a target at a piece's end
                    // is the piece it ends.)
                    let pf = layout.place(f.target).map(|p| p.0);
                    let pt = layout.place(t.target).map(|p| p.0);
                    if pf == pt {
                        line.same_place += 1;
                    } else {
                        line.other_piece += 1;
                    }
                } else {
                    line.wrong += 1;
                }
            }
            Some(_) => line.wrong += 1,
            None => {
                let pc = matches!(class(t), "PC-relative" | "branch");
                // (A branch to its own piece's start, as a recursive call
                // is, is to a label too: the start is the piece's, and
                // its end the one's before.)
                let holding = |rva: i64| {
                    u32::try_from(rva)
                        .ok()
                        .and_then(|r| layout.piece_holding(r))
                };
                let same = piece_of(i64::from(t.site)) == piece_of(point(t))
                    || holding(i64::from(t.site)).is_some_and(|k| holding(point(t)) == Some(k));
                if pc && same {
                    line.label += 1;
                } else {
                    line.missed += 1;
                }
            }
        }
    }
    let mut false_positives: BTreeMap<Source, u64> = BTreeMap::new();
    let mut by_confidence: BTreeMap<Confidence, (u64, u64)> = BTreeMap::new();
    let truth_by_site: BTreeMap<u32, &ImageReference> = truth.iter().map(|r| (r.site, r)).collect();
    let mut branches_across_cuts = 0;
    let branch = |kind: u16| {
        if machine == Machine::I386 {
            kind == i386::REL32
        } else if machine == Machine::AMD64 {
            kind == amd64::REL32
        } else {
            matches!(kind, arm64::BRANCH26 | arm64::BRANCH19 | arm64::BRANCH14)
        }
    };
    for i in &inference.inferred {
        let site = i.record.site;
        if !truth_sites.contains(&site) {
            if i.source == Source::Operand && branch(i.record.kind) {
                branches_across_cuts += 1;
            } else {
                *false_positives.entry(i.source).or_default() += 1;
            }
        }
        let e = by_confidence.entry(i.confidence).or_default();
        e.0 += 1;
        if let (Some(t), Some(f)) = (truth_by_site.get(&site), by_site.get(&site))
            && point(t) == point(f)
            && layout.place(t.target).map(|p| p.0) == layout.place(f.target).map(|p| p.0)
        {
            e.1 += 1;
        }
    }
    Ok(Score {
        lines: lines.into_values().collect(),
        false_positives: false_positives.into_iter().collect(),
        branches_across_cuts,
        by_confidence: by_confidence
            .into_iter()
            .map(|(c, (n, right))| (c, n, right))
            .collect(),
    })
}
