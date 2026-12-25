//! Each moved function's metadata regenerated for its new layout: its
//! [`CodeMap`] from its pieces' old and new offsets (the jumps added are
//! inserted bytes), then its `.pdata` entry checked, its unwind
//! information (x64 version 2's epilogs, ARM64's epilog scopes and length,
//! packed ARM64 data re-expressed as `.xdata` when its epilog moves), the
//! exception-handling tables its handler reaches (FH3's and FH4's
//! IP-to-state maps, FH4's continuations, SEH scope tables), and its
//! `.debug$S` records.
//!
//! What is regenerated is built from the module as raised (the old
//! addresses, through its references) and written into the lowered one.
//! A table that changes size is written anew at the end of its section,
//! and what refers to it is pointed there; the old bytes stay, unused.
//!
//! A function whose metadata can't be regenerated keeps its original
//! order ([`Kept`]): nothing is ever written that would be wrong.

// Offsets in a section and in a function are 32-bit, as COFF's are.
#![allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use turbonop_codeview::rebuild::{
    CodeMap, CodeMapError, Inserted, MovedFunction, Piece as CodePiece, Widening, rebuild_debug_s,
};
use turbonop_coff::Machine;
use turbonop_isa::{Label, Reference, Referent, Relation, SectionId, SymbolId};
use turbonop_isa_any::{AnyField, AnyIsa};
use turbonop_isa_code::any::{AnyEncode, VisitCode};
use turbonop_isa_code::{AnyCode, Data, DataField, DataReference, Item};
use turbonop_pe_image::eh_tables::{
    EhSource, EhTableError, EhTarget, Fh3Tables, Fh4CatchHandler, Fh4Continuations, Fh4IpState,
    Fh4IpToState, Fh4Tables, Fh4TryBlock, PlacedScope, ScopeTable, StateRange,
    ip_to_state_transitions, state_ranges,
};
use turbonop_pe_image::exception::{
    Arm64PackedUnwind, Arm64Unwind, UnwindDataError, X64Unwind, X64UnwindTail,
};

use super::lower::{Lowered, Own};
use super::{Function, FunctionModule, Placement, Unwind};
use crate::error::LowerError;
use crate::module::{Contents, Definition, Module, Section, SectionFormat};

/// The name of the section a module lowered with tables overflowing
/// ([`FunctionModule::lower_with_metadata_overflowing`]) gains for them.
pub const OVERFLOW_TABLES: &[u8] = b".xdata";

/// A function kept in its original order, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    /// The function, by index in [`FunctionModule::functions`].
    pub function: usize,
    /// Why.
    pub reason: KeepReason,
}

/// Why a function's metadata couldn't be regenerated for its new order.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeepReason {
    /// Its section didn't assemble with it moved (a short branch out of
    /// reach, on an instruction set whose branches aren't relaxed).
    Assemble,
    /// An instruction is shorter moved than it was, so the old code
    /// doesn't map to the new piece by piece.
    Shorter,
    /// Its pieces don't make a code map.
    CodeMap(CodeMapError),
    /// The `.pdata` entry doesn't span the new code.
    Pdata,
    /// The prolog isn't where it was.
    Prolog,
    /// An epilog would be split, or its new place can't be described.
    Epilog,
    /// x64: a jump added after the function's last code would leave the
    /// function, and the unwinder takes a jump out of a function as an
    /// epilog's.
    LeavesFunction,
    /// x64 chained unwind information whose chain ends in a record that
    /// names an exception handler whose tables may describe the
    /// function's code by its place (C++'s, a scope table with a range
    /// bound inside it, a handler not known), or whose links can't be
    /// followed.
    Chained,
    /// A procedure over several functions: the padding between them has
    /// less room than it had, a function that didn't move changed length,
    /// or the code after the last isn't where it was.
    Padding,
    /// ARM64 packed unwind data for a fragment (flag 2).
    Fragment,
    /// The unwind information doesn't decode, or doesn't encode moved.
    Unwind(UnwindDataError),
    /// Its exception handler isn't one whose data is known.
    Handler,
    /// Its exception-handling tables don't decode or encode.
    Tables(EhTableError),
    /// FH4 separated code (segments).
    Separated,
    /// A table names code outside the function it belongs to.
    Outside,
    /// A table is shared with another function, whose code it describes
    /// otherwise.
    Shared,
    /// Nothing to refer to a new table from: no symbol in the section, or
    /// no `.xdata` section for packed data re-expressed.
    NoSymbol,
    /// Its CodeView records can't be rebuilt.
    Debug(turbonop_codeview::rebuild::Error),
    /// A table of its would grow, in an image's piece that keeps its place
    /// and its size ([`PieceFormat::pinned`](crate::pe::PieceFormat::pinned)).
    Pinned,
}

impl fmt::Display for KeepReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeepReason::Assemble => f.write_str("its section doesn't assemble with it moved"),
            KeepReason::Shorter => f.write_str("an instruction is shorter moved"),
            KeepReason::CodeMap(e) => write!(f, "its code map: {e}"),
            KeepReason::Pdata => f.write_str("its .pdata entry doesn't span the new code"),
            KeepReason::Prolog => f.write_str("its prolog would move"),
            KeepReason::Epilog => f.write_str("an epilog would be split"),
            KeepReason::LeavesFunction => {
                f.write_str("a jump added at its end would leave the function")
            }
            KeepReason::Chained => {
                f.write_str("chained unwind information whose handler's tables name its code")
            }
            KeepReason::Padding => f.write_str(
                "its procedure covers several functions, and the bytes between or after them \
                 don't fit",
            ),
            KeepReason::Fragment => f.write_str("packed unwind data of a fragment"),
            KeepReason::Unwind(e) => write!(f, "its unwind information: {e}"),
            KeepReason::Handler => f.write_str("an exception handler whose data isn't known"),
            KeepReason::Tables(e) => write!(f, "its exception-handling tables: {e}"),
            KeepReason::Separated => f.write_str("FH4 separated code"),
            KeepReason::Outside => f.write_str("a table names code outside its function"),
            KeepReason::Shared => f.write_str("a table shared with another function"),
            KeepReason::NoSymbol => f.write_str("nothing to refer to a new table from"),
            KeepReason::Debug(e) => write!(f, "its CodeView records: {e}"),
            KeepReason::Pinned => {
                f.write_str("a table of its would grow data that keeps its place")
            }
        }
    }
}

/// What an item is, for mapping code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ItemKind {
    Label,
    Instruction,
    Other,
}

/// A code section assembled: each item's offset and kind, its bytes.
struct CodeLayout {
    items: Vec<u32>,
    kinds: Vec<ItemKind>,
    size: u32,
    bytes: Vec<u8>,
}

impl CodeLayout {
    /// Item `k`'s length in bytes.
    fn len(&self, k: usize) -> u32 {
        let next = self.items.get(k + 1).copied().unwrap_or(self.size);
        next.saturating_sub(self.items.get(k).copied().unwrap_or(next))
    }
}

/// Where everything in a module is.
struct Layouts {
    /// Each label's section and offset.
    labels: Vec<Option<(SectionId, u32)>>,
    /// Each code section's layout, by section index.
    code: Vec<Option<CodeLayout>>,
}

struct Kinds<'a>(&'a AnyCode);

impl VisitCode for Kinds<'_> {
    type Output = Vec<ItemKind>;
    fn visit<I: AnyEncode>(self, _: &I) -> Vec<ItemKind> {
        I::code(self.0).map_or_else(Vec::new, |code| {
            code.items
                .iter()
                .map(|item| match item {
                    Item::Label(_) => ItemKind::Label,
                    Item::Instruction(_) => ItemKind::Instruction,
                    _ => ItemKind::Other,
                })
                .collect()
        })
    }
}

impl Layouts {
    /// Every code section in `sections` assembled (the rest `None`), and
    /// every label's place.
    fn of(module: &Module<'_>, sections: &[bool]) -> Result<Self, LowerError> {
        let mut labels = vec![None; module.labels as usize];
        let mut code = Vec::with_capacity(module.sections.len());
        let mut set = |l: Label, at: (SectionId, u32)| {
            if let Some(slot) = labels.get_mut(l.0 as usize) {
                *slot = Some(at);
            }
        };
        // (The code sections assembled in parallel, the first error by
        // section order kept.)
        let wanted: Vec<usize> = (0..module.sections.len())
            .filter(|&i| {
                sections.get(i).copied().unwrap_or(false)
                    && matches!(module.sections[i].contents, Contents::Code(_))
            })
            .collect();
        let assembled = turbonop_par::map_balanced(&wanted, 16, |&i| {
            let id = SectionId(i as u32);
            let Contents::Code(c) = &module.sections[i].contents else {
                return Err(LowerError::NoInstructionSet { section: id });
            };
            let isa: &AnyIsa = module
                .isa
                .as_ref()
                .ok_or(LowerError::NoInstructionSet { section: id })?;
            let assembled = c
                .assemble(isa, 0, &Own(id))
                .map_err(|error| LowerError::Assemble { section: id, error })?;
            Ok((
                assembled.labels,
                CodeLayout {
                    items: assembled.items.iter().map(|&o| o as u32).collect(),
                    kinds: turbonop_isa_code::any::visit(isa, Kinds(c)),
                    size: assembled.bytes.len() as u32,
                    bytes: assembled.bytes,
                },
            ))
        });
        let mut assembled = assembled.into_iter();
        for (i, s) in module.sections.iter().enumerate() {
            let id = SectionId(i as u32);
            match &s.contents {
                Contents::Code(_) if sections.get(i).copied().unwrap_or(false) => {
                    let (labels, layout) = assembled.next().ok_or(LowerError::Layout)??;
                    for (l, o) in labels {
                        set(l, (id, o as u32));
                    }
                    code.push(Some(layout));
                }
                Contents::Data(d) => {
                    for &(l, o) in &d.labels {
                        set(l, (id, o));
                    }
                    code.push(None);
                }
                Contents::Uninitialized(u) => {
                    for &(l, o) in &u.labels {
                        set(l, (id, o as u32));
                    }
                    code.push(None);
                }
                Contents::Code(_) => code.push(None),
            }
        }
        Ok(Layouts { labels, code })
    }

    /// Where `symbol` is.
    fn symbol(&self, module: &Module<'_>, symbol: SymbolId) -> Option<(SectionId, u32)> {
        match module.symbols.get(symbol.0 as usize)?.definition {
            Definition::Label { section, label } => self
                .labels
                .get(label.0 as usize)
                .copied()
                .flatten()
                .filter(|p| p.0 == section),
            _ => None,
        }
    }

    /// Where `reference` lands: its symbol's place plus its addend.
    fn place(&self, module: &Module<'_>, reference: &Reference) -> Option<(SectionId, u32)> {
        let Referent::Symbol(s) = reference.referent else {
            return None;
        };
        let (section, at) = self.symbol(module, s)?;
        let at = u32::try_from(i64::from(at).checked_add(reference.addend)?).ok()?;
        Some((section, at))
    }
}

/// A section's data, if it is data.
fn data_of<'a>(module: &'a Module<'_>, section: SectionId) -> Option<&'a Data<AnyField>> {
    match &module.sections.get(section.0 as usize)?.contents {
        Contents::Data(d) => Some(d),
        _ => None,
    }
}

/// Whether `section` can't grow: an image's piece that keeps its place
/// ([`PieceFormat::pinned`](crate::pe::PieceFormat::pinned)), so that what
/// follows it keeps its place too.
fn keeps_size(module: &Module<'_>, section: SectionId) -> bool {
    module
        .sections
        .get(section.0 as usize)
        .is_some_and(|s| matches!(&s.format, SectionFormat::Pe(p) if p.pinned))
}

fn data_mut<'a>(module: &'a mut Module<'_>, section: SectionId) -> Option<&'a mut Data<AnyField>> {
    match &mut module.sections.get_mut(section.0 as usize)?.contents {
        Contents::Data(d) => Some(d),
        _ => None,
    }
}

/// The reference whose field starts at `offset`.
fn reference_at(data: &Data<AnyField>, offset: u32) -> Option<&DataReference<AnyField>> {
    let k = data
        .references
        .binary_search_by_key(&offset, |r| r.offset)
        .ok()?;
    data.references.get(k)
}

/// The references in `[start, end)`, their offsets from `start`.
fn references_in(data: &Data<AnyField>, start: u32, end: u32) -> Vec<DataReference<AnyField>> {
    let from = data.references.partition_point(|r| r.offset < start);
    data.references[from..]
        .iter()
        .take_while(|r| r.offset < end)
        .map(|r| DataReference {
            offset: r.offset - start,
            ..*r
        })
        .collect()
}

/// `[start, start + bytes.len())` replaced by `bytes`, with `references`
/// (offsets from `start`).
fn splice(
    data: &mut Data<AnyField>,
    start: u32,
    bytes: &[u8],
    references: Vec<DataReference<AnyField>>,
) {
    let end = start + bytes.len() as u32;
    data.bytes[start as usize..end as usize].copy_from_slice(bytes);
    let from = data.references.partition_point(|r| r.offset < start);
    let to = data.references.partition_point(|r| r.offset < end);
    data.references.splice(
        from..to,
        references.into_iter().map(|r| DataReference {
            offset: r.offset + start,
            ..r
        }),
    );
}

/// `bytes` appended at the next multiple of 4, with `references` (offsets
/// from their start): where they start.
fn append(
    data: &mut Data<AnyField>,
    bytes: &[u8],
    references: Vec<DataReference<AnyField>>,
) -> u32 {
    while !data.bytes.len().is_multiple_of(4) {
        data.bytes.push(0);
    }
    let at = data.bytes.len() as u32;
    data.bytes.extend_from_slice(bytes);
    data.references
        .extend(references.into_iter().map(|r| DataReference {
            offset: r.offset + at,
            ..r
        }));
    at
}

/// A four-byte image-relative field.
fn image_relative(reference: Reference, offset: u32) -> DataReference<AnyField> {
    DataReference {
        offset,
        field: DataField::Width(4),
        reference,
    }
}

/// Each data section's bytes with its references' addends written into
/// their fields, as an object holds them.
fn materialize(data: &Data<AnyField>) -> Vec<u8> {
    let mut bytes = data.bytes.clone();
    for r in &data.references {
        if let DataField::Width(w) = r.field {
            let at = r.offset as usize;
            if let Some(field) = bytes.get_mut(at..at + usize::from(w)) {
                field.copy_from_slice(&r.reference.addend.to_le_bytes()[..usize::from(w)]);
            }
        }
    }
    bytes
}

fn word(bytes: &[u8], at: u32) -> Option<u32> {
    let b = bytes.get(at as usize..at as usize + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// The old module's tables, read through its references.
struct OldTables<'a> {
    module: &'a Module<'a>,
    layouts: &'a Layouts,
    bytes: &'a BTreeMap<u32, Vec<u8>>,
}

impl EhSource for OldTables<'_> {
    type Place = (u32, u32);

    fn bytes(&self, place: (u32, u32)) -> Option<&[u8]> {
        self.bytes.get(&place.0)?.get(place.1 as usize..)
    }

    fn follow(&self, place: (u32, u32), offset: u32, _: u32) -> Option<(u32, u32)> {
        let d = data_of(self.module, SectionId(place.0))?;
        let r = reference_at(d, place.1.checked_add(offset)?)?;
        let (s, o) = self.layouts.place(self.module, &r.reference)?;
        self.bytes.contains_key(&s.0).then_some((s.0, o))
    }
}

/// A function's place, old and new.
#[derive(Clone, Copy, Debug)]
struct Span {
    old_start: u32,
    old_len: u32,
    new_start: u32,
    new_len: u32,
}

/// The handlers whose data is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HandlerKind {
    /// No code in its data (`__GSHandlerCheck`).
    Plain,
    /// A scope table first.
    Scopes,
    /// An FH3 `FuncInfo`'s address first.
    Fh3,
    /// An FH4 `FuncInfo4`'s address first.
    Fh4,
}

fn handler_kind(name: &[u8]) -> Option<HandlerKind> {
    // (ARM64EC's names start with `#`.)
    let name = name.strip_prefix(b"#").unwrap_or(name);
    Some(match name {
        b"__GSHandlerCheck" => HandlerKind::Plain,
        b"__C_specific_handler" | b"__C_specific_handler_noexcept" | b"__GSHandlerCheck_SEH" => {
            HandlerKind::Scopes
        }
        b"__CxxFrameHandler3" | b"__GSHandlerCheck_EH" => HandlerKind::Fh3,
        b"__CxxFrameHandler4" | b"__GSHandlerCheck_EH4" => HandlerKind::Fh4,
        _ => return None,
    })
}

impl<'data> FunctionModule<'data> {
    /// The module, each function's blocks in `orders[function]` as
    /// [`lower`](Self::lower) takes them, with every moved function's
    /// metadata regenerated: its `.pdata` and unwind information, the
    /// exception-handling tables its handler reaches, and its `.debug$S`
    /// records. A function whose metadata can't be regenerated, or whose
    /// section doesn't assemble with it moved, is lowered in its original
    /// order instead, and said so in [`Lowered::kept`].
    ///
    /// # Errors
    ///
    /// [`LowerError`]: as [`lower`](Self::lower), for what isn't a moved
    /// function's.
    pub fn lower_with_metadata(&self, orders: &[Vec<usize>]) -> Result<Lowered<'data>, LowerError> {
        self.lower_with_metadata_overflowing(orders, false)
    }

    /// [`lower_with_metadata`](Self::lower_with_metadata), and, where
    /// `overflow`, a table that would grow a section that keeps its size
    /// (an image's pinned piece, [`PieceFormat::pinned`](crate::pe::PieceFormat::pinned))
    /// written anew in a section of its own instead
    /// ([`OVERFLOW_TABLES`]: a data section the lowered module gains after
    /// its others, made the first time), what refers to it pointed there,
    /// rather than its function kept in order ([`KeepReason::Pinned`]).
    ///
    /// # Errors
    ///
    /// As [`lower_with_metadata`](Self::lower_with_metadata).
    pub fn lower_with_metadata_overflowing(
        &self,
        orders: &[Vec<usize>],
        overflow: bool,
    ) -> Result<Lowered<'data>, LowerError> {
        let mut orders: Vec<Vec<usize>> = self
            .functions
            .iter()
            .enumerate()
            .map(|(f, function)| match orders.get(f) {
                Some(o) if !o.is_empty() => o.clone(),
                _ => function.identity(),
            })
            .collect();
        let code: Vec<bool> = self
            .module
            .sections
            .iter()
            .map(|s| matches!(s.contents, Contents::Code(_)))
            .collect();
        let old = Layouts::of(&self.module, &code)?;
        let mut kept = Vec::new();
        loop {
            let mut keep: Vec<(usize, KeepReason)> = Vec::new();
            let lc = self.lower_code(&orders, true);
            match lc {
                Ok(mut lowered) => {
                    match self.rebuild_metadata(&old, &orders, &mut lowered, overflow) {
                        Ok(()) => {
                            lowered.kept = kept;
                            return Ok(lowered);
                        }
                        Err(failures) => keep = failures,
                    }
                }
                Err(LowerError::Assemble { section, error }) => {
                    for (f, function) in self.functions.iter().enumerate() {
                        if function.section == section && !is_identity(&orders[f]) {
                            keep.push((f, KeepReason::Assemble));
                        }
                    }
                    if keep.is_empty() {
                        return Err(LowerError::Assemble { section, error });
                    }
                }
                Err(e) => return Err(e),
            }
            let mut progress = false;
            for (f, reason) in keep {
                if !is_identity(&orders[f]) {
                    orders[f] = self.functions[f].identity();
                    kept.push(Kept {
                        function: f,
                        reason,
                    });
                    progress = true;
                }
            }
            if !progress {
                return Err(LowerError::Metadata);
            }
        }
    }

    /// What each function's order must keep for its metadata to be
    /// regenerated: blocks glued across its prolog (x64 and ARM64) and its
    /// epilogs (x64: a block ending in an epilog's instruction, and its
    /// version 2 epilogs; ARM64: its epilog scopes), and x64 code that
    /// runs off its end last. [`shuffle_placed`](super::shuffle_placed)
    /// keeps them.
    ///
    /// # Errors
    ///
    /// [`LowerError::Assemble`]: a code section doesn't assemble.
    pub fn placements(&self) -> Result<Vec<Placement>, LowerError> {
        let code: Vec<bool> = self
            .module
            .sections
            .iter()
            .map(|s| matches!(s.contents, Contents::Code(_)))
            .collect();
        let old = Layouts::of(&self.module, &code)?;
        let x64 = self.machine() == Machine::AMD64;
        let mut bytes: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        for function in &self.functions {
            if let Some(info) = function.unwind.as_ref().and_then(|u| u.information)
                && !bytes.contains_key(&info.section.0)
                && let Some(d) = data_of(&self.module, info.section)
            {
                bytes.insert(info.section.0, materialize(d));
            }
        }
        Ok(turbonop_par::map(&self.functions, 256, |function| {
            let mut placement = Placement {
                glued: vec![false; function.blocks.len()],
                last: None,
            };
            let Some(Some(o)) = old.code.get(function.section.0 as usize) else {
                return placement;
            };
            let start = o.items.get(function.items.start).copied().unwrap_or(0);
            let starts: Vec<u32> = function
                .blocks
                .iter()
                .map(|b| o.items.get(b.items.start).copied().unwrap_or(0) - start)
                .collect();
            // Spans that must stay together: the prolog, the epilogs.
            let mut spans: Vec<(u32, u32)> = Vec::new();
            if let Some(u) = &function.unwind {
                let length = function
                    .items
                    .end
                    .checked_sub(1)
                    .and_then(|k| o.items.get(k))
                    .map_or(0, |&e| e - start);
                spans.extend(unwind_spans(u, &bytes, &self.module, x64, length));
            }
            // x86: each frame data record's prolog (its unwinder takes
            // the bytes after the record's start as the prolog's).
            for (range, base) in &function.debug.frames {
                if let Some(d) = data_of(&self.module, range.section) {
                    spans.extend(
                        frame_spans(&d.bytes, range.start, range.end)
                            .into_iter()
                            .map(|(s, e)| (base + s, base + e)),
                    );
                }
            }
            // (And each FPO record's: its prolog size at byte 14.)
            for (range, start) in &function.debug.fpo {
                let prolog = data_of(&self.module, range.section)
                    .and_then(|d| d.bytes.get(range.start as usize + 14))
                    .map_or(0, |&b| u32::from(b));
                if prolog > 0 {
                    spans.push((*start, start.saturating_add(prolog)));
                }
            }
            for (b, block) in function.blocks.iter().enumerate() {
                let next = function.blocks.get(b + 1);
                if block.fall_through == Some(function.end) && x64 {
                    placement.last = Some(b);
                }
                let Some(next) = next else { continue };
                let falls = block.fall_through == Some(next.label);
                // Its last instruction an epilog's.
                let last = (block.items.start..block.items.end)
                    .rev()
                    .find(|&k| o.len(k) > 0 && o.kinds.get(k) == Some(&ItemKind::Instruction));
                if x64
                    && falls
                    && let Some(k) = last
                {
                    let at = o.items[k] as usize;
                    if is_x64_epilog_instruction(
                        o.bytes.get(at..at + o.len(k) as usize).unwrap_or(&[]),
                    ) {
                        placement.glued[b] = true;
                    }
                }
                let boundary = starts[b + 1];
                if spans.iter().any(|&(s, e)| s < boundary && boundary < e) {
                    placement.glued[b] = true;
                }
            }
            placement
        }))
    }

    /// Regenerates the moved functions' metadata in `lowered`; or says
    /// which functions can't have theirs (each moved).
    fn rebuild_metadata(
        &self,
        old: &Layouts,
        orders: &[Vec<usize>],
        lowered: &mut Lowered<'data>,
        overflow: bool,
    ) -> Result<(), Vec<(usize, KeepReason)>> {
        let moved: Vec<usize> = (0..self.functions.len())
            .filter(|&f| !is_identity(&orders[f]))
            .collect();
        lowered.maps = vec![None; self.functions.len()];
        if moved.is_empty() {
            return Ok(());
        }
        let mut changed = vec![false; self.module.sections.len()];
        for &f in &moved {
            changed[self.functions[f].section.0 as usize] = true;
        }
        let all = |reason: KeepReason| -> Vec<(usize, KeepReason)> {
            moved.iter().map(|&f| (f, reason.clone())).collect()
        };
        let new = Layouts::of(&lowered.module, &changed).map_err(|_| all(KeepReason::Assemble))?;

        // Each function's span, and the moved ones' maps.
        let mut spans: Vec<Option<Span>> = vec![None; self.functions.len()];
        let mut new_index: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        for (layout, origins) in self.sections.iter().zip(&lowered.origins) {
            let n = origins.iter().flatten().max().map_or(0, |&m| m + 1);
            let mut map = vec![usize::MAX; n];
            for (j, o) in origins.iter().enumerate() {
                if let Some(o) = o {
                    map[*o] = j;
                }
            }
            new_index.insert(layout.section.0, map);
        }
        for (f, function) in self.functions.iter().enumerate() {
            let s = function.section.0;
            let (Some(Some(o)), Some(index)) = (old.code.get(s as usize), new_index.get(&s)) else {
                continue;
            };
            let (Some(&first), Some(last)) = (
                o.items.get(function.items.start),
                function.items.end.checked_sub(1),
            ) else {
                continue;
            };
            let Some(&end) = o.items.get(last) else {
                continue;
            };
            let new_span = match new.code.get(s as usize) {
                Some(Some(n)) => {
                    let at = |k: usize| index.get(k).and_then(|&j| n.items.get(j)).copied();
                    at(function.items.start)
                        .zip(at(last))
                        .and_then(|(start, end)| Some((start, end.checked_sub(start)?)))
                }
                // (Its section is unchanged.)
                _ => Some((first, end - first)),
            };
            if let Some((new_start, new_len)) = new_span {
                spans[f] = Some(Span {
                    old_start: first,
                    old_len: end - first,
                    new_start,
                    new_len,
                });
            }
        }
        let mut failures = Vec::new();
        for &f in &moved {
            match self.code_map(f, old, &new, &new_index, lowered, spans[f]) {
                Ok(map) => lowered.maps[f] = Some(map),
                Err(reason) => failures.push((f, reason)),
            }
        }
        if !failures.is_empty() {
            return Err(failures);
        }

        let mut bytes = BTreeMap::new();
        for (i, s) in self.module.sections.iter().enumerate() {
            if let Contents::Data(d) = &s.contents {
                bytes.insert(i as u32, materialize(d));
            }
        }
        let mut r = Rebuild {
            functions: &self.functions,
            old_module: &self.module,
            old,
            new: &new,
            bytes: &bytes,
            spans: &spans,
            maps: &lowered.maps,
            moved: &moved,
            by_section: {
                let mut by: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
                for (f, function) in self.functions.iter().enumerate() {
                    by.entry(function.section.0).or_default().push(f);
                }
                by
            },
            failures: Vec::new(),
            fh3: BTreeMap::new(),
            fh4_users: BTreeMap::new(),
            new_records: Vec::new(),
            overflow,
            overflow_tables: None,
        };
        let module = &mut lowered.module;
        // Who uses each FH4 FuncInfo, to find shared ones.
        for (f, function) in self.functions.iter().enumerate() {
            if let Some((HandlerKind::Fh4 | HandlerKind::Fh3, place)) = r.func_info(function) {
                let kind = r.func_info(function).map(|x| x.0);
                if kind == Some(HandlerKind::Fh4) {
                    r.fh4_users.entry(place).or_default().push(f);
                } else {
                    r.fh3.entry(place).or_default().push(f);
                }
            }
        }
        for &f in &moved {
            if let Err(reason) = r.function(f, module) {
                r.failures.push((f, reason));
            }
        }
        r.new_records(module);
        r.fh3_tables(module);
        let mut rebuilt = DebugRebuilt::default();
        r.debug(module, &mut rebuilt);
        if !r.failures.is_empty() {
            return Err(r.failures);
        }
        lowered.widenings = rebuilt.widenings;
        lowered.procedures = rebuilt.joined;
        lowered.rebuilt = rebuilt.procedures;
        Ok(())
    }

    /// Function `f`'s code map: its old code's pieces where lowering put
    /// them, the jumps and alignment it added inserted bytes.
    fn code_map(
        &self,
        f: usize,
        old: &Layouts,
        new: &Layouts,
        new_index: &BTreeMap<u32, Vec<usize>>,
        lowered: &Lowered<'_>,
        span: Option<Span>,
    ) -> Result<CodeMap, KeepReason> {
        let function = &self.functions[f];
        let s = function.section.0;
        let broken = KeepReason::CodeMap(CodeMapError::EntryMoved);
        let span = span.ok_or(broken.clone())?;
        let (Some(Some(o)), Some(Some(n)), Some(index)) = (
            old.code.get(s as usize),
            new.code.get(s as usize),
            new_index.get(&s),
        ) else {
            return Err(broken);
        };
        let layout = self
            .sections
            .iter()
            .position(|l| l.section == function.section)
            .ok_or(broken.clone())?;
        let origins = &lowered.origins[layout];
        let first = *index.get(function.items.start).ok_or(broken.clone())?;
        let last = function
            .items
            .end
            .checked_sub(1)
            .and_then(|k| index.get(k))
            .copied()
            .ok_or(broken.clone())?;
        if first == usize::MAX || last == usize::MAX || last < first {
            return Err(broken);
        }
        let new_len = n.items[last] - span.new_start;
        let x64 = self
            .module
            .isa
            .as_ref()
            .is_some_and(|i| matches!(i, AnyIsa::X86(_)))
            && self.machine() == Machine::AMD64;
        let mut pieces: Vec<CodePiece> = Vec::new();
        // The last old instruction placed: its item.
        let mut previous: Option<usize> = None;
        for j in first..=last {
            let new_length = n.len(j);
            match origins[j] {
                Some(k) => {
                    let old_length = o.len(k);
                    if old_length == 0 {
                        continue;
                    }
                    if new_length < old_length {
                        return Err(KeepReason::Shorter);
                    }
                    let piece = CodePiece {
                        old_start: o.items[k] - span.old_start,
                        new_start: n.items[j] - span.new_start,
                        len: old_length,
                    };
                    match pieces.last_mut() {
                        Some(p)
                            if p.old_start + p.len == piece.old_start
                                && p.new_start + p.len == piece.new_start =>
                        {
                            p.len += piece.len;
                        }
                        _ => pieces.push(piece),
                    }
                    previous = Some(k);
                }
                None if new_length > 0 && n.kinds[j] == ItemKind::Instruction && x64 => {
                    // A jump added: after the function's last byte it
                    // leaves the function; after an epilog's instruction
                    // it splits the epilog.
                    let Some(k) = previous else {
                        return Err(broken);
                    };
                    if o.items[k] + o.len(k) - span.old_start == span.old_len {
                        return Err(KeepReason::LeavesFunction);
                    }
                    let at = o.items[k] as usize;
                    if o.kinds[k] == ItemKind::Instruction
                        && is_x64_epilog_instruction(
                            o.bytes.get(at..at + o.len(k) as usize).unwrap_or(&[]),
                        )
                    {
                        return Err(KeepReason::Epilog);
                    }
                }
                None => {}
            }
        }
        CodeMap::new(span.old_len, new_len, pieces).map_err(KeepReason::CodeMap)
    }

    fn machine(&self) -> Machine {
        self.module.machine()
    }
}

/// A function's prolog and epilogs, as offsets in it (start, end).
fn unwind_spans(
    u: &Unwind,
    bytes: &BTreeMap<u32, Vec<u8>>,
    module: &Module<'_>,
    x64: bool,
    length: u32,
) -> Vec<(u32, u32)> {
    let mut spans = Vec::new();
    let record = u.information.and_then(|i| {
        bytes
            .get(&i.section.0)
            .and_then(|b| b.get(i.start as usize..i.end as usize))
    });
    if x64 {
        let Some(r) = record else { return spans };
        let Some(size) = X64Unwind::size(r) else {
            return spans;
        };
        let Ok(x) = X64Unwind::decode(&r[..size]) else {
            return spans;
        };
        spans.push((0, u32::from(x.prolog_size)));
        if let Some(e) = &x.epilogs {
            for s in e.starts(length) {
                spans.push((s, s + u32::from(e.size) + 1));
            }
        }
        return spans;
    }
    let x = match record {
        Some(r) => Arm64Unwind::size(r).and_then(|n| Arm64Unwind::decode(&r[..n]).ok()),
        None => data_of(module, u.entry.section)
            .and_then(|d| word(&materialize(d), u.entry.start + 4))
            .and_then(Arm64PackedUnwind::decode)
            .and_then(|p| p.to_xdata().ok()),
    };
    let Some(x) = x else { return spans };
    spans.push((0, 4 * x.prolog_instructions()));
    for (s, index) in x.epilog_starts().unwrap_or_default() {
        if let Some(n) = x.epilog_instructions(usize::from(index)) {
            spans.push((s, s + 4 * n));
        }
    }
    spans
}

/// x86: the prologs of the frame data records in `bytes[start..end]` (a
/// frame data subsection's contents: its base, then 32 bytes a record),
/// as offsets from the base (start, end).
fn frame_spans(bytes: &[u8], start: u32, end: u32) -> Vec<(u32, u32)> {
    let Some(records) = bytes.get(start as usize + 4..end as usize) else {
        return Vec::new();
    };
    records
        .as_chunks::<32>()
        .0
        .iter()
        .filter_map(|r| {
            let at = u32::from_le_bytes([r[0], r[1], r[2], r[3]]);
            let prolog = u32::from(u16::from_le_bytes([r[24], r[25]]));
            (prolog > 0).then(|| (at, at.saturating_add(prolog)))
        })
        .collect()
}

/// Whether x64 `bytes` are an instruction the unwinder takes as part of an
/// epilog: `pop` of a register, `add rsp, imm`, `lea rsp, [...]`.
fn is_x64_epilog_instruction(bytes: &[u8]) -> bool {
    let (rex, rest) = match bytes.split_first() {
        Some((&b, rest)) if b & 0xF0 == 0x40 => (b, rest),
        _ => (0, bytes),
    };
    match rest {
        [0x58..=0x5F] => true,
        [0x83 | 0x81, modrm, ..] => rex & 8 != 0 && *modrm == 0xC4,
        [0x8D, modrm, ..] => rex & 8 != 0 && (modrm >> 3) & 7 == 4 && rex & 4 == 0,
        _ => false,
    }
}

/// Whether `order` is the original.
fn is_identity(order: &[usize]) -> bool {
    order.iter().enumerate().all(|(k, &b)| k == b)
}

/// The regeneration's state.
struct Rebuild<'a, 'data> {
    functions: &'a [Function],
    old_module: &'a Module<'data>,
    old: &'a Layouts,
    new: &'a Layouts,
    /// The old data sections' bytes, addends written in.
    bytes: &'a BTreeMap<u32, Vec<u8>>,
    spans: &'a [Option<Span>],
    maps: &'a [Option<CodeMap>],
    moved: &'a [usize],
    /// Each code section's functions, in order.
    by_section: BTreeMap<u32, Vec<usize>>,
    failures: Vec<(usize, KeepReason)>,
    /// FH3 `FuncInfo`s, by place, and the functions whose handler data
    /// names each.
    fh3: BTreeMap<(u32, u32), Vec<usize>>,
    /// FH4 `FuncInfo4`s, by place, and the functions naming each.
    fh4_users: BTreeMap<(u32, u32), Vec<usize>>,
    /// In an image, the new `.xdata` records of packed unwind data
    /// re-expressed, written after every moved record: a link places an
    /// object's new `.xdata` section after its others. Each: the function,
    /// the record, and its `.pdata` entry's place.
    new_records: Vec<(usize, Vec<u8>, SectionId, u32)>,
    /// Whether a table that would grow a section that keeps its size goes
    /// to [`OVERFLOW_TABLES`] instead.
    overflow: bool,
    /// That section in the lowered module, and the symbol at its start,
    /// once made.
    overflow_tables: Option<(SectionId, SymbolId)>,
}

impl Rebuild<'_, '_> {
    fn source(&self) -> OldTables<'_> {
        OldTables {
            module: self.old_module,
            layouts: self.old,
            bytes: self.bytes,
        }
    }

    fn is_moved(&self, f: usize) -> bool {
        self.maps.get(f).is_some_and(Option::is_some)
    }

    /// Where a table that would grow `section` goes: `None` if `section`
    /// may grow; else, where overflowing is allowed, the overflow section
    /// ([`OVERFLOW_TABLES`], made the first time) and the symbol at its
    /// start.
    fn grown_elsewhere(
        &mut self,
        module: &mut Module<'_>,
        section: SectionId,
    ) -> Result<Option<(SectionId, SymbolId)>, KeepReason> {
        if !keeps_size(module, section) {
            return Ok(None);
        }
        self.overflow_section(module).map(Some)
    }

    /// The overflow section ([`OVERFLOW_TABLES`]) and the symbol at its
    /// start, made the first time; [`KeepReason::Pinned`] where
    /// overflowing isn't allowed.
    fn overflow_section(
        &mut self,
        module: &mut Module<'_>,
    ) -> Result<(SectionId, SymbolId), KeepReason> {
        use turbonop_coff::section_characteristics as scn;
        if !self.overflow {
            return Err(KeepReason::Pinned);
        }
        if let Some(t) = self.overflow_tables {
            return Ok(t);
        }
        let id = SectionId(u32::try_from(module.sections.len()).map_err(|_| KeepReason::Pinned)?);
        let symbol = SymbolId(u32::try_from(module.symbols.len()).map_err(|_| KeepReason::Pinned)?);
        let label = module.label();
        module.sections.push(Section {
            name: alloc::borrow::Cow::Borrowed(OVERFLOW_TABLES),
            kind: crate::module::SectionKind::Unwind,
            alignment: 4,
            flags: u64::from(scn::CNT_INITIALIZED_DATA | scn::MEM_READ),
            contents: Contents::Data(Data {
                bytes: Vec::new(),
                references: Vec::new(),
                labels: vec![(label, 0)],
            }),
            format: SectionFormat::New,
        });
        module.symbols.push(crate::module::Symbol {
            name: alloc::borrow::Cow::Borrowed(b""),
            binding: crate::module::Binding::Local,
            definition: Definition::Label { section: id, label },
            format: crate::module::SymbolFormat::New,
        });
        self.overflow_tables = Some((id, symbol));
        Ok((id, symbol))
    }

    /// `place` (an `.xdata` section, a symbol in it, and the symbol's
    /// offset) to append a record to; where that section keeps its size,
    /// the overflow section's start instead.
    fn record_place(
        &mut self,
        module: &mut Module<'_>,
        place: (SectionId, SymbolId, u32),
    ) -> Result<(SectionId, SymbolId, u32), KeepReason> {
        Ok(match self.grown_elsewhere(module, place.0)? {
            Some((section, symbol)) => (section, symbol, 0),
            None => place,
        })
    }

    /// The handler a function's unwind information names, and the place
    /// its data's first word refers to (an FH3 or FH4 `FuncInfo`).
    fn func_info(&self, function: &Function) -> Option<(HandlerKind, (u32, u32))> {
        let handler = function.unwind.as_ref()?.handler.as_ref()?;
        let name = &self
            .old_module
            .symbols
            .get(handler.symbol?.0 as usize)?
            .name;
        let kind = handler_kind(name)?;
        if !matches!(kind, HandlerKind::Fh3 | HandlerKind::Fh4) {
            return None;
        }
        let d = data_of(self.old_module, handler.field.section)?;
        let r = reference_at(d, handler.field.end)?;
        let (s, o) = self.old.place(self.old_module, &r.reference)?;
        Some((kind, (s.0, o)))
    }

    /// The function whose old code holds `offset` in `section` (its end
    /// too, if `end`), and the offset in it.
    fn function_at(&self, section: SectionId, offset: u32, end: bool) -> Option<(usize, u32)> {
        self.by_section.get(&section.0)?.iter().find_map(|&f| {
            let span = self.spans.get(f).copied().flatten()?;
            let rel = offset.checked_sub(span.old_start)?;
            (rel < span.old_len || (end && rel == span.old_len)).then_some((f, rel))
        })
    }

    /// Where function `f`'s old offset `x` (a point: its end maps to the
    /// new end) is now, in its section.
    fn new_place(&self, f: usize, x: u32) -> Option<(SectionId, u32)> {
        let span = self.spans.get(f).copied().flatten()?;
        let moved = match self.maps.get(f) {
            Some(Some(map)) => map.new_point(x)?,
            _ => x,
        };
        Some((self.functions[f].section, span.new_start + moved))
    }

    /// `template`'s referent, with the addend that lands at `place` in the
    /// lowered module.
    fn reference_to(
        &self,
        module: &Module<'_>,
        template: &Reference,
        place: (SectionId, u32),
    ) -> Option<Reference> {
        let Referent::Symbol(s) = template.referent else {
            return None;
        };
        let at = self.new_position(module, s)?;
        (at.0 == place.0).then(|| Reference {
            addend: i64::from(place.1) - i64::from(at.1),
            ..*template
        })
    }

    /// Where symbol `s` is in the lowered module.
    fn new_position(&self, module: &Module<'_>, s: SymbolId) -> Option<(SectionId, u32)> {
        let Definition::Label { section, .. } = module.symbols.get(s.0 as usize)?.definition else {
            return None;
        };
        match self.new.code.get(section.0 as usize) {
            Some(Some(_)) => self.new.symbol(module, s),
            // (A section lowering didn't change: as it was.)
            _ => self.old.symbol(self.old_module, s),
        }
    }

    /// Function `f`'s `.pdata` entry checked, its unwind information and
    /// handler data regenerated.
    fn function(&mut self, f: usize, module: &mut Module<'_>) -> Result<(), KeepReason> {
        let function = &self.functions[f];
        let Some(unwind) = function.unwind.as_ref() else {
            return Ok(());
        };
        let map = self.maps[f].as_ref().ok_or(KeepReason::Pdata)?;
        let span = self.spans[f].ok_or(KeepReason::Pdata)?;
        let pdata = unwind.entry;
        let size = pdata.end - pdata.start;
        // The begin (and x64's end) land where the function is now.
        {
            let d = data_of(module, pdata.section).ok_or(KeepReason::Pdata)?;
            let land = |at: u32| {
                reference_at(d, at).and_then(|r| {
                    let Referent::Symbol(s) = r.reference.referent else {
                        return None;
                    };
                    let p = self.new_position(module, s)?;
                    Some((p.0, (i64::from(p.1) + r.reference.addend) as u32))
                })
            };
            if land(pdata.start) != Some((function.section, span.new_start)) {
                return Err(KeepReason::Pdata);
            }
            if size == 12
                && land(pdata.start + 4) != Some((function.section, span.new_start + map.new_len()))
            {
                return Err(KeepReason::Pdata);
            }
        }
        if size == 12 {
            self.x64(f, unwind, map, module)
        } else {
            self.arm64(f, unwind, map, module)
        }
    }

    fn x64(
        &mut self,
        f: usize,
        unwind: &Unwind,
        map: &CodeMap,
        module: &mut Module<'_>,
    ) -> Result<(), KeepReason> {
        let info = unwind.information.ok_or(KeepReason::Pdata)?;
        let bytes = self
            .bytes
            .get(&info.section.0)
            .and_then(|b| b.get(info.start as usize..info.end as usize))
            .ok_or(KeepReason::Unwind(UnwindDataError::Truncated))?;
        let size = X64Unwind::size(bytes).ok_or(KeepReason::Unwind(UnwindDataError::Truncated))?;
        let head = X64Unwind::decode(&bytes[..size]).map_err(KeepReason::Unwind)?;
        // (Of a Native AOT program, what its runtime reads starts there, and
        // runs on past the record: it would be left behind.)
        if head.padding != 0 {
            return Err(KeepReason::Unwind(UnwindDataError::Unsupported(
                "padding slot",
            )));
        }
        // (What follows the codes: a handler's RVA, or the function the
        // record chains to.)
        let tail = match head.tail {
            X64UnwindTail::Chained(_) => {
                self.chain_allows_moving(f, info, size)?;
                12
            }
            X64UnwindTail::Handler { .. } => 4,
            X64UnwindTail::None => 0,
        };
        let prefix_len = size - tail;
        if !prolog_kept(map, u32::from(head.prolog_size)) {
            return Err(KeepReason::Prolog);
        }
        let mut prefix = None;
        if let Some(epilogs) = &head.epilogs {
            let size = u32::from(epilogs.size);
            let mut starts = Vec::new();
            for s in epilogs.starts(map.old_len()) {
                starts.push(moved_span(map, s, size + 1).ok_or(KeepReason::Epilog)?);
            }
            let mut h = head.clone();
            h.set_epilog_starts(map.new_len(), &starts)
                .map_err(|_| KeepReason::Epilog)?;
            let mut out = Vec::new();
            loop {
                out.clear();
                h.encode(&mut out).map_err(KeepReason::Unwind)?;
                out.truncate(out.len() - tail);
                if out.len() >= prefix_len {
                    break;
                }
                // (Padding: two distances of 0 list nothing.)
                if let Some(e) = &mut h.epilogs {
                    e.distances.extend([0, 0]);
                }
            }
            prefix = Some(out);
        }
        self.write_record(f, unwind, prefix_len, prefix, module)
    }

    fn arm64(
        &mut self,
        f: usize,
        unwind: &Unwind,
        map: &CodeMap,
        module: &mut Module<'_>,
    ) -> Result<(), KeepReason> {
        let pdata = unwind.entry;
        let Some(info) = unwind.information else {
            // Packed: in the entry's second word.
            let w = self
                .bytes
                .get(&pdata.section.0)
                .and_then(|b| word(b, pdata.start + 4))
                .ok_or(KeepReason::Pdata)?;
            let packed = Arm64PackedUnwind::decode(w).ok_or(KeepReason::Pdata)?;
            if packed.flag != 1 {
                return Err(KeepReason::Fragment);
            }
            if packed.function_length != map.old_len() {
                return Err(KeepReason::Pdata);
            }
            let mut x = packed.to_xdata().map_err(KeepReason::Unwind)?;
            if !prolog_kept(map, 4 * x.prolog_instructions()) {
                return Err(KeepReason::Prolog);
            }
            let starts = self.arm64_epilogs(&x, map)?;
            let instructions = x
                .epilog_starts()
                .and_then(|s| {
                    s.first()
                        .and_then(|&(_, i)| x.epilog_instructions(i.into()))
                })
                .unwrap_or(0);
            let at_end = starts
                .iter()
                .all(|&s| s + 4 * instructions == map.new_len());
            if at_end {
                let again = Arm64PackedUnwind {
                    function_length: map.new_len(),
                    ..packed
                };
                if let Ok(w) = again.encode() {
                    let d = data_mut(module, pdata.section).ok_or(KeepReason::Pdata)?;
                    splice(d, pdata.start + 4, &w.to_le_bytes(), Vec::new());
                    return Ok(());
                }
            }
            x.function_length = map.new_len();
            x.set_epilog_start_offsets(&starts)
                .map_err(KeepReason::Unwind)?;
            let mut out = Vec::new();
            x.encode(&mut out).map_err(KeepReason::Unwind)?;
            let section = self.functions[f].section;
            if let SectionFormat::Pe(p) = &module.sections[section.0 as usize].format {
                // (Into the module's non-COMDAT `.xdata` now, as its
                // object's link does; else later, as a new section's.)
                return match self.image_xdata_for(section, p.module, module, false) {
                    Some(place) => {
                        let place = self.record_place(module, place)?;
                        point_at_record(module, place, &out, pdata.section, pdata.start)
                    }
                    None => {
                        self.new_records.push((f, out, pdata.section, pdata.start));
                        Ok(())
                    }
                };
            }
            let place = match self.xdata_for(f, module) {
                Some(x) => x,
                None => new_xdata(section, module).ok_or(KeepReason::NoSymbol)?,
            };
            return point_at_record(module, place, &out, pdata.section, pdata.start);
        };
        let bytes = self
            .bytes
            .get(&info.section.0)
            .and_then(|b| b.get(info.start as usize..info.end as usize))
            .ok_or(KeepReason::Unwind(UnwindDataError::Truncated))?;
        let size =
            Arm64Unwind::size(bytes).ok_or(KeepReason::Unwind(UnwindDataError::Truncated))?;
        let mut x = Arm64Unwind::decode(&bytes[..size]).map_err(KeepReason::Unwind)?;
        if x.function_length != map.old_len() {
            return Err(KeepReason::Pdata);
        }
        let has_handler = x.handler.is_some();
        let prefix_len = size - if has_handler { 4 } else { 0 };
        if !prolog_kept(map, 4 * x.prolog_instructions()) {
            return Err(KeepReason::Prolog);
        }
        let starts = self.arm64_epilogs(&x, map)?;
        x.function_length = map.new_len();
        x.set_epilog_start_offsets(&starts)
            .map_err(KeepReason::Unwind)?;
        let mut out = Vec::new();
        x.encode(&mut out).map_err(KeepReason::Unwind)?;
        out.truncate(out.len() - if has_handler { 4 } else { 0 });
        self.write_record(f, unwind, prefix_len, Some(out), module)
    }

    /// Whether function `f`, whose x64 record `info` (`size` bytes) is
    /// chained, may have its blocks reordered: [`KeepReason::Chained`]
    /// unless the record its chain ends in (followed through the module's
    /// references, at most 32 links) names no exception handler, names
    /// `__GSHandlerCheck` (whose data names no code), or names a scope
    /// table none of whose ranges begins or ends inside `f`'s code. A
    /// fragment's exception handler is the one its chain ends in, whose
    /// tables describe the parent's code; a range that the fragment holds
    /// whole holds it whole in any order, a range bound inside it
    /// doesn't.
    fn chain_allows_moving(
        &self,
        f: usize,
        info: crate::function::DataRange,
        size: usize,
    ) -> Result<(), KeepReason> {
        let chained = KeepReason::Chained;
        let (mut section, mut field) = (info.section, info.start + size as u32 - 4);
        for _ in 0..32 {
            let d = data_of(self.old_module, section).ok_or(chained.clone())?;
            let r = reference_at(d, field).ok_or(chained.clone())?;
            let (s, at) = self
                .old
                .place(self.old_module, &r.reference)
                .ok_or(chained.clone())?;
            let record = self
                .bytes
                .get(&s.0)
                .and_then(|b| b.get(at as usize..))
                .ok_or(chained.clone())?;
            let size = X64Unwind::size(record).ok_or(chained.clone())? as u32;
            let flags = record[0] >> 3;
            // (`UNW_FLAG_CHAININFO` 4; `EHANDLER` 1, `UHANDLER` 2.)
            if flags & 4 != 0 {
                (section, field) = (s, at + size - 4);
                continue;
            }
            if flags & 3 == 0 {
                return Ok(());
            }
            // The handler, by its name.
            let d = data_of(self.old_module, s).ok_or(chained.clone())?;
            let handler = reference_at(d, at + size - 4).ok_or(chained.clone())?;
            let Referent::Symbol(h) = handler.reference.referent else {
                return Err(chained);
            };
            let name = self
                .old_module
                .symbols
                .get(h.0 as usize)
                .map(|s| &s.name[..])
                .unwrap_or_default();
            return match handler_kind(name) {
                Some(HandlerKind::Plain) => Ok(()),
                Some(HandlerKind::Scopes) => self.scopes_bound_outside(f, s, at + size),
                _ => Err(chained),
            };
        }
        Err(chained)
    }

    /// Whether every range of the scope table at `table` in `section`
    /// begins and ends outside function `f`'s code (or at its ends); else
    /// [`KeepReason::Chained`].
    fn scopes_bound_outside(
        &self,
        f: usize,
        section: SectionId,
        table: u32,
    ) -> Result<(), KeepReason> {
        let chained = KeepReason::Chained;
        let span = self
            .spans
            .get(f)
            .copied()
            .flatten()
            .ok_or(chained.clone())?;
        let code = self.functions[f].section;
        let bytes = self
            .bytes
            .get(&section.0)
            .and_then(|b| b.get(table as usize..))
            .ok_or(chained.clone())?;
        let scopes = ScopeTable::decode(bytes).map_err(|_| chained.clone())?;
        let d = data_of(self.old_module, section).ok_or(chained.clone())?;
        for i in 0..scopes.scopes.len() {
            for field in [0, 4] {
                let at = table + 4 + 16 * i as u32 + field;
                let r = reference_at(d, at).ok_or(chained.clone())?;
                let (s, o) = self
                    .old
                    .place(self.old_module, &r.reference)
                    .ok_or(chained.clone())?;
                if s == code && span.old_start < o && o < span.old_start + span.old_len {
                    return Err(chained);
                }
            }
        }
        Ok(())
    }

    /// An ARM64 record's epilogs' new starts.
    fn arm64_epilogs(&self, x: &Arm64Unwind, map: &CodeMap) -> Result<Vec<u32>, KeepReason> {
        let mut starts = Vec::new();
        for (s, index) in x.epilog_starts().ok_or(KeepReason::Epilog)? {
            let n = x
                .epilog_instructions(usize::from(index))
                .ok_or(KeepReason::Epilog)?;
            starts.push(moved_span(map, s, 4 * n.max(1)).ok_or(KeepReason::Epilog)?);
        }
        Ok(starts)
    }

    /// An `.xdata` section for function `f`'s new unwind information: one
    /// in its COMDAT, or (outside one) one outside every COMDAT; a symbol
    /// in it, and the symbol's offset.
    fn xdata_for(&self, f: usize, module: &Module<'_>) -> Option<(SectionId, SymbolId, u32)> {
        let section = self.functions[f].section;
        let group = module.groups.iter().find(|g| g.sections.contains(&section));
        let candidates: Vec<SectionId> = (0..module.sections.len() as u32)
            .map(SectionId)
            .filter(|s| {
                let sec = &module.sections[s.0 as usize];
                &sec.name[..] == b".xdata"
                    && matches!(sec.contents, Contents::Data(_))
                    && match group {
                        Some(g) => g.sections.contains(s),
                        None => !module.groups.iter().any(|g| g.sections.contains(s)),
                    }
            })
            .collect();
        for x in candidates {
            for (k, symbol) in module.symbols.iter().enumerate() {
                if let Definition::Label { section, .. } = symbol.definition
                    && section == x
                    && let Some((_, at)) = self.old.symbol(self.old_module, SymbolId(k as u32))
                {
                    return Some((x, SymbolId(k as u32), at));
                }
            }
        }
        None
    }

    /// The new records held back ([`Rebuild::new_records`]) written, in
    /// their functions' order, each at the end of its `.xdata` piece.
    fn new_records(&mut self, module: &mut Module<'_>) {
        for (f, out, pdata, at) in core::mem::take(&mut self.new_records) {
            let section = self.functions[f].section;
            let owner = match &module.sections[section.0 as usize].format {
                SectionFormat::Pe(p) => p.module,
                _ => None,
            };
            // (No `.xdata` piece to put it after, in tier C, which knows
            // no modules: the overflow section, where it may be.)
            let place = match self.image_xdata_for(section, owner, module, true) {
                Some(place) => self.record_place(module, place),
                None => self
                    .overflow_section(module)
                    .map(|(s, symbol)| (s, symbol, 0))
                    .map_err(|_| KeepReason::NoSymbol),
            };
            let written = place.and_then(|place| point_at_record(module, place, &out, pdata, at));
            if let Err(reason) = written {
                self.failures.push((f, reason));
            }
        }
    }

    /// In an image, the `.xdata` piece a function's new record goes at the
    /// end of, where a link of its object would put it. Code not in a
    /// COMDAT: in its module's non-COMDAT `.xdata`, if there is one. Else
    /// (`new_section`: the object's own new `.xdata` section, after its
    /// others): after the module's last `.xdata`, or else after the last
    /// of the modules before it.
    fn image_xdata_for(
        &self,
        section: SectionId,
        owner: Option<u16>,
        module: &Module<'_>,
        new_section: bool,
    ) -> Option<(SectionId, SymbolId, u32)> {
        use turbonop_coff::section_characteristics::LNK_COMDAT;
        let owner = owner?;
        let comdat = |s: &crate::module::Section<'_>| s.flags & u64::from(LNK_COMDAT) != 0;
        let code_comdat = comdat(&module.sections[section.0 as usize]);
        // (Each `.xdata` piece: its module, whether a COMDAT's, its RVA.)
        let mut pieces: Vec<(u16, bool, u32, SectionId)> = module
            .sections
            .iter()
            .enumerate()
            .filter_map(|(i, s)| match (&s.format, &s.contents) {
                (SectionFormat::Pe(p), Contents::Data(_)) if &s.name[..] == b".xdata" => Some((
                    p.module?,
                    comdat(s),
                    p.rva,
                    SectionId(u32::try_from(i).ok()?),
                )),
                _ => None,
            })
            .collect();
        pieces.sort_unstable_by_key(|p| (p.0, p.2));
        let own: Vec<SectionId> = if new_section {
            pieces
                .iter()
                .rev()
                .filter(|p| p.0 == owner)
                .chain(pieces.iter().rev().filter(|p| p.0 < owner))
                .map(|p| p.3)
                .collect()
        } else {
            pieces
                .iter()
                .filter(|p| p.0 == owner && !code_comdat && !p.1)
                .map(|p| p.3)
                .collect()
        };
        own.into_iter().find_map(|x| {
            module.symbols.iter().enumerate().find_map(|(k, symbol)| {
                let id = SymbolId(u32::try_from(k).ok()?);
                match symbol.definition {
                    Definition::Label { section, .. } if section == x => {
                        let (_, at) = self.old.symbol(self.old_module, id)?;
                        Some((x, id, at))
                    }
                    _ => None,
                }
            })
        })
    }

    /// Writes function `f`'s unwind record: its unwind codes (`prefix`, if
    /// they changed, else as they were), the handler's field, and its
    /// data (a scope table rebuilt); in place if the record keeps its
    /// length, else at the end of its section, with the `.pdata` entry
    /// pointed there.
    fn write_record(
        &mut self,
        f: usize,
        unwind: &Unwind,
        prefix_len: usize,
        prefix: Option<Vec<u8>>,
        module: &mut Module<'_>,
    ) -> Result<(), KeepReason> {
        let info = unwind.information.ok_or(KeepReason::Pdata)?;
        let mut data = None;
        if let Some(handler) = &unwind.handler {
            let name = handler
                .symbol
                .and_then(|s| self.old_module.symbols.get(s.0 as usize))
                .map(|s| &s.name[..])
                .unwrap_or_default();
            match handler_kind(name).ok_or(KeepReason::Handler)? {
                HandlerKind::Plain | HandlerKind::Fh3 => {}
                HandlerKind::Scopes => {
                    data = Some(self.scope_table(f, handler.field.end, info.end, module)?);
                }
                HandlerKind::Fh4 => self.fh4(f, module)?,
            }
        }
        if prefix.is_none() && data.is_none() {
            return Ok(());
        }
        let d = data_of(module, info.section).ok_or(KeepReason::Pdata)?;
        let old_len = (info.end - info.start) as usize;
        let mut bytes = d.bytes[info.start as usize..info.end as usize].to_vec();
        let mut references = references_in(d, info.start, info.end);
        if let Some(prefix) = prefix {
            bytes.splice(..prefix_len, prefix.iter().copied());
            let shift = prefix.len() as i64 - prefix_len as i64;
            for r in &mut references {
                r.offset = (i64::from(r.offset) + shift) as u32;
            }
        }
        if let Some((table, table_references, old_table_len)) = data {
            // (The handler's data starts after its field.)
            let start = bytes.len() - (old_len - prefix_len - 4);
            let end = start + old_table_len;
            bytes.splice(start..end, table.iter().copied());
            let shift = table.len() as i64 - old_table_len as i64;
            references.retain(|r| !(start..end).contains(&(r.offset as usize)));
            for r in &mut references {
                if r.offset as usize >= end {
                    r.offset = (i64::from(r.offset) + shift) as u32;
                }
            }
            references.extend(table_references.into_iter().map(|r| DataReference {
                offset: r.offset + start as u32,
                ..r
            }));
            references.sort_by_key(|r| r.offset);
        }
        let shared = self
            .functions
            .iter()
            .filter(|g| g.unwind.as_ref().and_then(|u| u.information) == Some(info))
            .count()
            > 1;
        let grows = bytes.len() != old_len || shared;
        if !grows {
            let d = data_mut(module, info.section).ok_or(KeepReason::Pdata)?;
            splice(d, info.start, &bytes, references);
            return Ok(());
        }
        let elsewhere = self.grown_elsewhere(module, info.section)?;
        let d =
            data_mut(module, elsewhere.map_or(info.section, |e| e.0)).ok_or(KeepReason::Pdata)?;
        let at = append(d, &bytes, references);
        // The entry's reference to the record, pointed at its copy.
        let field = unwind.entry.start
            + if unwind.entry.end - unwind.entry.start == 12 {
                8
            } else {
                4
            };
        let p = data_mut(module, unwind.entry.section).ok_or(KeepReason::Pdata)?;
        let r = p
            .references
            .iter_mut()
            .find(|r| r.offset == field)
            .ok_or(KeepReason::Pdata)?;
        if let Some((_, symbol)) = elsewhere {
            r.reference.referent = Referent::Symbol(symbol);
            r.reference.addend = i64::from(at);
            return Ok(());
        }
        let Referent::Symbol(s) = r.reference.referent else {
            return Err(KeepReason::NoSymbol);
        };
        let (section, symbol_at) = self
            .old
            .symbol(self.old_module, s)
            .ok_or(KeepReason::NoSymbol)?;
        if section != info.section {
            return Err(KeepReason::NoSymbol);
        }
        r.reference.addend = i64::from(at) - i64::from(symbol_at);
        Ok(())
    }

    /// Function `f`'s scope table, at `start` (to at most `end`) in its
    /// unwind information's section, rebuilt: the table's bytes, its
    /// references (offsets from its start), and the old table's length.
    #[allow(clippy::type_complexity)]
    fn scope_table(
        &self,
        f: usize,
        start: u32,
        end: u32,
        module: &Module<'_>,
    ) -> Result<(Vec<u8>, Vec<DataReference<AnyField>>, usize), KeepReason> {
        let map = self.maps[f].as_ref().ok_or(KeepReason::Outside)?;
        let section = self.functions[f]
            .unwind
            .as_ref()
            .and_then(|u| u.information)
            .ok_or(KeepReason::Pdata)?
            .section;
        let bytes = self
            .bytes
            .get(&section.0)
            .and_then(|b| b.get(start as usize..end as usize))
            .ok_or(KeepReason::Tables(EhTableError::Truncated))?;
        let table = ScopeTable::decode(bytes).map_err(KeepReason::Tables)?;
        let old = data_of(self.old_module, section).ok_or(KeepReason::Pdata)?;
        let at = |i: usize, field: u32| start + 4 + 16 * i as u32 + field;
        let code =
            |i: usize, field: u32, end: bool| -> Result<Option<(Reference, u32)>, KeepReason> {
                let Some(r) = reference_at(old, at(i, field)) else {
                    return Ok(None);
                };
                let (s, o) = self
                    .old
                    .place(self.old_module, &r.reference)
                    .ok_or(KeepReason::Outside)?;
                match self.function_at(s, o, end) {
                    Some((g, rel)) if g == f => Ok(Some((r.reference, rel))),
                    _ => Err(KeepReason::Outside),
                }
            };
        let mut placed = Vec::with_capacity(table.scopes.len());
        let mut fields = Vec::with_capacity(table.scopes.len());
        for i in 0..table.scopes.len() {
            let (Some(begin), Some(end)) = (code(i, 0, false)?, code(i, 4, true)?) else {
                return Err(KeepReason::Outside);
            };
            let target = code(i, 12, true)?;
            let handler = reference_at(old, at(i, 8)).map(|r| r.reference);
            let pieces = map
                .new_ranges(&[(begin.1, end.1)], Inserted::Continuing)
                .into_iter()
                .map(|(s, e)| s..e)
                .collect();
            placed.push(PlacedScope {
                pieces,
                // (The scope's index, to find it again.)
                handler: i as u32,
                jump_target: i as u32,
            });
            fields.push((begin.0, handler, target));
        }
        let rebuilt = ScopeTable::from_pieces(&placed).map_err(KeepReason::Tables)?;
        let span = self.spans[f].ok_or(KeepReason::Outside)?;
        let section_of = self.functions[f].section;
        let mut out = Vec::new();
        let mut references = Vec::new();
        let mut table_out = ScopeTable::default();
        for (k, scope) in rebuilt.scopes.iter().enumerate() {
            let i = scope.handler as usize;
            let old_scope = table.scopes[i];
            let (begin_template, handler, target) = &fields[i];
            let base = 4 + 16 * k as u32;
            for (field, x) in [(0, scope.begin), (4, scope.end)] {
                let r = self
                    .reference_to(module, begin_template, (section_of, span.new_start + x))
                    .ok_or(KeepReason::NoSymbol)?;
                references.push(image_relative(r, base + field));
            }
            if let Some(h) = handler {
                references.push(image_relative(*h, base + 8));
            }
            let jump_target = match target {
                Some((template, rel)) => {
                    let place = self.new_place(f, *rel).ok_or(KeepReason::Outside)?;
                    let r = self
                        .reference_to(module, template, place)
                        .ok_or(KeepReason::NoSymbol)?;
                    references.push(image_relative(r, base + 12));
                    0
                }
                None => old_scope.jump_target,
            };
            table_out.scopes.push(turbonop_pe_image::eh_tables::Scope {
                begin: 0,
                end: 0,
                handler: if handler.is_some() {
                    0
                } else {
                    old_scope.handler
                },
                jump_target,
            });
        }
        table_out.encode(&mut out).map_err(KeepReason::Tables)?;
        Ok((out, references, table.encoded_len()))
    }

    /// Function `f`'s FH4 tables: its IP-to-state map rebuilt over its new
    /// code, and its catch handlers' continuations moved.
    fn fh4(&mut self, f: usize, module: &mut Module<'_>) -> Result<(), KeepReason> {
        let map = self.maps[f].as_ref().ok_or(KeepReason::Outside)?;
        let (_, place) = self
            .func_info(&self.functions[f])
            .ok_or(KeepReason::Tables(EhTableError::Missing("the FuncInfo4")))?;
        if self.fh4_users.get(&place).is_some_and(|u| u.len() > 1) {
            return Err(KeepReason::Shared);
        }
        let tables = Fh4Tables::read(&self.source(), place).map_err(KeepReason::Tables)?;
        let Fh4IpToState::Map(ip) = &tables.ip_to_state else {
            return Err(KeepReason::Separated);
        };
        // The map.
        let transitions: Vec<(u32, i32)> = ip.value.iter().map(|e| (e.offset, e.state)).collect();
        if transitions.iter().any(|t| t.0 > map.old_len()) {
            return Err(KeepReason::Outside);
        }
        let ranges = moved_states(map, &state_ranges(&transitions, map.old_len()));
        let entries: Vec<Fh4IpState> = ip_to_state_transitions(&ranges)
            .map_err(KeepReason::Tables)?
            .into_iter()
            .map(|(offset, state)| Fh4IpState { offset, state })
            .collect();
        let mut out = Vec::new();
        Fh4IpState::encode_map(&entries, &mut out).map_err(KeepReason::Tables)?;
        let field = tables
            .func_info
            .value
            .encode(&mut Vec::new())
            .into_iter()
            .find(|r| r.target == EhTarget::IpToStateMap)
            .ok_or(KeepReason::Tables(EhTableError::Missing(
                "the IP-to-state map",
            )))?
            .offset;
        self.append_and_point(module, ip.place.0, &out, Vec::new(), place, field)?;
        // The continuations.
        if let Some(try_map) = &tables.try_block_map {
            let try_fields = Fh4TryBlock::encode_map(&try_map.value, &mut Vec::new())
                .map_err(KeepReason::Tables)?;
            for (i, array) in tables.handler_arrays.iter().enumerate() {
                let mut handlers: Vec<Fh4CatchHandler> = array.value.clone();
                let mut changed = false;
                let mut addresses = false;
                for h in &mut handlers {
                    match &mut h.continuations {
                        Fh4Continuations::Offsets(offsets) => {
                            for o in offsets {
                                let n = map.new_point(*o).ok_or(KeepReason::Outside)?;
                                changed |= n != *o;
                                *o = n;
                            }
                        }
                        Fh4Continuations::Addresses(a) => addresses |= !a.is_empty(),
                    }
                }
                let old_fields = Fh4CatchHandler::encode_array(&array.value, &mut Vec::new())
                    .map_err(KeepReason::Tables)?;
                if addresses {
                    // (MSVC writes offsets; continuations by address are
                    // left for when a compiler is seen writing them.)
                    return Err(KeepReason::Tables(EhTableError::Unsupported(
                        "continuations by address",
                    )));
                }
                if !changed {
                    continue;
                }
                let mut out = Vec::new();
                let new_fields = Fh4CatchHandler::encode_array(&handlers, &mut out)
                    .map_err(KeepReason::Tables)?;
                if new_fields.len() != old_fields.len() {
                    return Err(KeepReason::Tables(EhTableError::OutOfRange(
                        "handler fields",
                    )));
                }
                let old = data_of(self.old_module, SectionId(array.place.0))
                    .ok_or(KeepReason::Outside)?;
                let references: Vec<DataReference<AnyField>> = old_fields
                    .iter()
                    .zip(&new_fields)
                    .filter_map(|(o, n)| {
                        reference_at(old, array.place.1 + o.offset)
                            .map(|r| image_relative(r.reference, n.offset))
                    })
                    .collect();
                let field = try_fields
                    .get(i)
                    .ok_or(KeepReason::Tables(EhTableError::Missing("a handler array")))?
                    .offset;
                self.append_and_point(
                    module,
                    array.place.0,
                    &out,
                    references,
                    try_map.place,
                    field,
                )?;
            }
        }
        Ok(())
    }

    /// Appends `bytes` (with `references`) to section `section`, and
    /// points the reference `field` bytes past `from` at them.
    fn append_and_point(
        &mut self,
        module: &mut Module<'_>,
        section: u32,
        bytes: &[u8],
        references: Vec<DataReference<AnyField>>,
        from: (u32, u32),
        field: u32,
    ) -> Result<(), KeepReason> {
        let elsewhere = self.grown_elsewhere(module, SectionId(section))?;
        let d = data_mut(module, elsewhere.map_or(SectionId(section), |e| e.0))
            .ok_or(KeepReason::NoSymbol)?;
        let at = append(d, bytes, references);
        let f = data_mut(module, SectionId(from.0)).ok_or(KeepReason::NoSymbol)?;
        let r = f
            .references
            .iter_mut()
            .find(|r| r.offset == from.1 + field)
            .ok_or(KeepReason::NoSymbol)?;
        if let Some((_, symbol)) = elsewhere {
            r.reference.referent = Referent::Symbol(symbol);
            r.reference.addend = i64::from(at);
            return Ok(());
        }
        let Referent::Symbol(s) = r.reference.referent else {
            return Err(KeepReason::NoSymbol);
        };
        let (symbol_section, symbol_at) = self
            .old
            .symbol(self.old_module, s)
            .ok_or(KeepReason::NoSymbol)?;
        if symbol_section.0 != section {
            return Err(KeepReason::NoSymbol);
        }
        r.reference.addend = i64::from(at) - i64::from(symbol_at);
        Ok(())
    }

    /// Every FH3 `FuncInfo` whose IP-to-state map covers moved code: the
    /// map rebuilt, each function's entries over its new code, in the
    /// map's order of functions. A failure keeps every moved function the
    /// map names, or whose handler data names the `FuncInfo`.
    fn fh3_tables(&mut self, module: &mut Module<'_>) {
        let places: Vec<((u32, u32), Vec<usize>)> =
            self.fh3.iter().map(|(p, u)| (*p, u.clone())).collect();
        for (place, users) in places {
            let mut related: BTreeSet<usize> = users.iter().copied().collect();
            match self.fh3_table(place, &mut related, module) {
                Ok(()) => {}
                Err(reason) => {
                    for f in related {
                        if self.is_moved(f) && !self.failures.iter().any(|x| x.0 == f) {
                            self.failures.push((f, reason.clone()));
                        }
                    }
                }
            }
        }
    }

    fn fh3_table(
        &mut self,
        place: (u32, u32),
        related: &mut BTreeSet<usize>,
        module: &mut Module<'_>,
    ) -> Result<(), KeepReason> {
        let tables = Fh3Tables::read(&self.source(), place).map_err(KeepReason::Tables)?;
        let Some(ip) = tables.ip_to_state_map else {
            return Ok(());
        };
        let old = data_of(self.old_module, SectionId(ip.place.0)).ok_or(KeepReason::Outside)?;
        // Each entry's function and offset in it.
        let mut groups: Vec<StateGroup> = Vec::new();
        for (i, e) in ip.value.iter().enumerate() {
            let r = reference_at(old, ip.place.1 + 8 * i as u32).ok_or(KeepReason::Outside)?;
            let (s, o) = self
                .old
                .place(self.old_module, &r.reference)
                .ok_or(KeepReason::Outside)?;
            let (g, rel) = self.function_at(s, o, false).ok_or(KeepReason::Outside)?;
            related.insert(g);
            match groups.last_mut() {
                Some(last) if last.function == g => last.transitions.push((rel, e.state)),
                _ => {
                    if groups.iter().any(|x| x.function == g) {
                        return Err(KeepReason::Tables(EhTableError::Unsupported(
                            "a function's entries apart",
                        )));
                    }
                    groups.push(StateGroup {
                        function: g,
                        transitions: vec![(rel, e.state)],
                        template: r.reference,
                    });
                }
            }
        }
        if !related.iter().any(|&f| self.moved.contains(&f)) {
            return Ok(());
        }
        let mut out = Vec::new();
        let mut references = Vec::new();
        let mut previous = -1;
        for StateGroup {
            function: g,
            transitions,
            template,
        } in &groups
        {
            let span = self.spans[*g].ok_or(KeepReason::Outside)?;
            let last_state = transitions.last().map_or(previous, |t| t.1);
            let entries = match self.maps[*g].as_ref() {
                Some(map) => {
                    let mut t = transitions.clone();
                    if t.first().is_some_and(|x| x.0 > 0) {
                        t.insert(0, (0, previous));
                    }
                    let ranges = moved_states(map, &state_ranges(&t, span.old_len));
                    ip_to_state_transitions(&ranges).map_err(KeepReason::Tables)?
                }
                None => transitions.clone(),
            };
            previous = last_state;
            for (x, state) in entries {
                let at = out.len() as u32;
                let r = self
                    .reference_to(
                        module,
                        template,
                        (self.functions[*g].section, span.new_start + x),
                    )
                    .ok_or(KeepReason::NoSymbol)?;
                references.push(image_relative(r, at));
                out.extend_from_slice(&[0; 4]);
                out.extend_from_slice(&state.to_le_bytes());
            }
        }
        let count = (out.len() / 8) as u32;
        // `FuncInfo`: the count at 20, the map at 24.
        self.append_and_point(module, ip.place.0, &out, references, place, 24)?;
        let d = data_mut(module, SectionId(place.0)).ok_or(KeepReason::Outside)?;
        let at = place.1 as usize + 20;
        d.bytes
            .get_mut(at..at + 4)
            .ok_or(KeepReason::Tables(EhTableError::Truncated))?
            .copy_from_slice(&count.to_le_bytes());
        Ok(())
    }

    /// Every `.debug$S` section with a moved function's records, rebuilt;
    /// the joined maps of procedures over several functions in
    /// `procedures`.
    fn debug(&mut self, module: &mut Module<'_>, out: &mut DebugRebuilt) {
        // Each code section's functions, by old start.
        let mut by_code: BTreeMap<u32, Vec<(u32, usize)>> = BTreeMap::new();
        for (g, function) in self.functions.iter().enumerate() {
            if let Some(span) = self.spans[g] {
                by_code
                    .entry(function.section.0)
                    .or_default()
                    .push((span.old_start, g));
            }
        }
        for v in by_code.values_mut() {
            v.sort_unstable();
        }
        // Each section's procedures with a moved function's code.
        let mut by_section: BTreeMap<u32, Vec<DebugProcedure>> = BTreeMap::new();
        for (f, function) in self.functions.iter().enumerate() {
            let debug = &function.debug;
            let mut lines: Vec<_> = debug.lines.clone();
            for p in &debug.procedures {
                let l = lines
                    .iter()
                    .position(|l| l.section == p.section)
                    .map(|k| lines.remove(k).start);
                let functions = self.covered(f, p.section.0, p.start, &by_code);
                if functions.iter().any(|&g| self.is_moved(g)) {
                    by_section
                        .entry(p.section.0)
                        .or_default()
                        .push(DebugProcedure {
                            procedure: p.start,
                            lines: l,
                            functions,
                        });
                }
            }
            if self.is_moved(f) && !lines.is_empty() {
                self.failures.push((
                    f,
                    KeepReason::Debug(turbonop_codeview::rebuild::Error::NotFound {
                        at: lines[0].start,
                    }),
                ));
            }
        }
        let inlinee_files = self.inlinee_files();
        // (One that failed is in its old order next time.)
        let failed: BTreeSet<usize> = self.failures.iter().map(|y| y.0).collect();
        let sections: Vec<(u32, Vec<DebugProcedure>)> = by_section
            .into_iter()
            .map(|(section, all)| {
                let jobs: Vec<_> = all
                    .into_iter()
                    .filter(|x| !x.functions.iter().any(|g| failed.contains(g)))
                    .collect();
                (section, jobs)
            })
            .filter(|(_, jobs)| !jobs.is_empty())
            .collect();
        // Each section rebuilt on its own, in parallel; where one fails,
        // which of its procedures fail alone.
        let run =
            |this: &Self, module: &Module<'_>, section: u32, jobs: &[DebugProcedure]| match this
                .debug_section(section, jobs, &inlinee_files, module)
            {
                Ok(rebuilt) => Ok(rebuilt),
                Err(reason) => {
                    let alone: Vec<Option<KeepReason>> = jobs
                        .iter()
                        .map(|x| {
                            this.debug_section(
                                section,
                                core::slice::from_ref(x),
                                &inlinee_files,
                                module,
                            )
                            .err()
                        })
                        .collect();
                    Err((reason, alone))
                }
            };
        let this = &*self;
        let shared = &*module;
        let results = turbonop_par::map_balanced(&sections, 1, |(section, jobs)| {
            run(this, shared, *section, jobs)
        });
        let mut failed = failed;
        for ((section, jobs), result) in sections.iter().zip(results) {
            // (A function that failed in an earlier section: its procedures
            // here are left out, as they would have been one at a time.)
            let fewer: Vec<DebugProcedure>;
            let (jobs, result) = if jobs
                .iter()
                .any(|x| x.functions.iter().any(|g| failed.contains(g)))
            {
                fewer = jobs
                    .iter()
                    .filter(|x| !x.functions.iter().any(|g| failed.contains(g)))
                    .cloned()
                    .collect();
                if fewer.is_empty() {
                    continue;
                }
                let result = run(self, module, *section, &fewer);
                (&fewer[..], result)
            } else {
                (&jobs[..], result)
            };
            let before = self.failures.len();
            match result {
                Ok((rebuilt, update)) => {
                    update.apply(&mut module.sections[*section as usize]);
                    out.widenings.extend(rebuilt.widenings);
                    out.joined.extend(rebuilt.joined);
                    out.procedures.extend(rebuilt.procedures);
                }
                Err((reason, alone)) => {
                    let mut any = false;
                    for (x, r) in jobs.iter().zip(&alone) {
                        if let Some(r) = r {
                            self.fail_procedure(x, r);
                            any = true;
                        }
                    }
                    if !any {
                        for x in jobs {
                            self.fail_procedure(x, &reason);
                        }
                    }
                }
            }
            failed.extend(self.failures[before..].iter().map(|y| y.0));
        }
    }

    /// The moved functions of a procedure whose records can't be rebuilt.
    fn fail_procedure(&mut self, procedure: &DebugProcedure, reason: &KeepReason) {
        for &g in &procedure.functions {
            if self.is_moved(g) {
                self.failures.push((g, reason.clone()));
            }
        }
    }

    /// The functions whose code the procedure at `procedure` in `.debug$S`
    /// section `section`, function `f`'s, covers: `f`, and after it, in
    /// order, the others in its length (a parent's funclets, as LLVM
    /// writes them).
    fn covered(
        &self,
        f: usize,
        section: u32,
        procedure: u32,
        by_code: &BTreeMap<u32, Vec<(u32, usize)>>,
    ) -> Vec<usize> {
        let mut out = vec![f];
        let (Some(span), Some(length)) = (
            self.spans[f],
            self.bytes
                .get(&section)
                .and_then(|b| word(b, procedure + 16)),
        ) else {
            return out;
        };
        let end = span.old_start.saturating_add(length);
        if let Some(functions) = by_code.get(&self.functions[f].section.0) {
            let from = functions.partition_point(|&(start, _)| start <= span.old_start);
            out.extend(
                functions[from..]
                    .iter()
                    .take_while(|&&(start, _)| start < end)
                    .map(|&(_, g)| g),
            );
        }
        out
    }

    /// The code map of a procedure over several functions (`functions`,
    /// by old start, the first its own), `length` old bytes: theirs, and
    /// the padding between them where the new padding has room for it.
    fn joined(&self, functions: &[usize], length: u32) -> Result<CodeMap, KeepReason> {
        let padding = KeepReason::Padding;
        let base = functions
            .first()
            .and_then(|&f| self.spans[f])
            .ok_or(padding.clone())?;
        let mut pieces: Vec<CodePiece> = Vec::new();
        let (mut old_at, mut new_at) = (0u32, 0u32);
        for &g in functions {
            let span = self.spans[g].ok_or(padding.clone())?;
            let old_offset = span.old_start - base.old_start;
            let new_offset = span
                .new_start
                .checked_sub(base.new_start)
                .ok_or(padding.clone())?;
            let (Some(old_gap), Some(new_gap)) = (
                old_offset.checked_sub(old_at),
                new_offset.checked_sub(new_at),
            ) else {
                return Err(padding);
            };
            if old_gap > 0 {
                if new_gap < old_gap {
                    return Err(padding);
                }
                pieces.push(CodePiece {
                    old_start: old_at,
                    new_start: new_at,
                    len: old_gap,
                });
            }
            let map = match &self.maps[g] {
                Some(m) => m.clone(),
                None if span.new_len == span.old_len => CodeMap::identity(span.old_len),
                None => return Err(padding),
            };
            pieces.extend(map.pieces().iter().map(|p| CodePiece {
                old_start: p.old_start + old_offset,
                new_start: p.new_start + new_offset,
                len: p.len,
            }));
            old_at = old_offset + map.old_len();
            new_at = new_offset + map.new_len();
        }
        // Code after the last function that is in none (MSVC's ARM64
        // fragments can end before their `ret`): where it was, after the
        // last function, if the same bytes are there.
        if length > old_at {
            let tail = length - old_at;
            let section = self.functions[functions[0]].section.0 as usize;
            let (Some(Some(o)), Some(Some(n))) =
                (self.old.code.get(section), self.new.code.get(section))
            else {
                return Err(padding);
            };
            let (old_from, new_from) = (
                (base.old_start + old_at) as usize,
                (base.new_start + new_at) as usize,
            );
            let (Some(old_tail), Some(new_tail)) = (
                o.bytes.get(old_from..old_from + tail as usize),
                n.bytes.get(new_from..new_from + tail as usize),
            ) else {
                return Err(padding);
            };
            if old_tail != new_tail {
                return Err(padding);
            }
            pieces.push(CodePiece {
                old_start: old_at,
                new_start: new_at,
                len: tail,
            });
            old_at = length;
            new_at += tail;
        }
        let map = CodeMap::new(old_at, new_at, pieces).map_err(KeepReason::CodeMap)?;
        if length < old_at {
            clipped(&map, length).ok_or(padding)
        } else {
            Ok(map)
        }
    }

    /// Each inlinee's file, from every `.debug$S`'s inlinee lines.
    fn inlinee_files(&self) -> BTreeMap<u32, u32> {
        let mut out = BTreeMap::new();
        for (i, s) in self.old_module.sections.iter().enumerate() {
            if &s.name[..] != b".debug$S" {
                continue;
            }
            let Some(bytes) = self.bytes.get(&(i as u32)) else {
                continue;
            };
            let Ok(subsections) = turbonop_codeview::c13::section_subsections(bytes) else {
                continue;
            };
            for sub in subsections {
                // (`DEBUG_S_INLINEELINES`.)
                if sub.kind == 0xF6
                    && let Ok(lines) = turbonop_codeview::c13::InlineeLines::parse(sub.data)
                {
                    for e in lines.entries {
                        out.entry(e.inlinee).or_insert(e.file);
                    }
                }
            }
        }
        out
    }

    /// `.debug$S` section `section` rebuilt for `procedures`; the lexical
    /// blocks widened, and the joined maps of procedures over several
    /// functions.
    fn debug_section(
        &self,
        section: u32,
        procedures: &[DebugProcedure],
        inlinee_files: &BTreeMap<u32, u32>,
        module: &Module<'_>,
    ) -> Result<(DebugRebuilt, DebugUpdate), KeepReason> {
        let unsupported =
            |at| KeepReason::Debug(turbonop_codeview::rebuild::Error::NotFound { at });
        let old = data_of(self.old_module, SectionId(section)).ok_or(unsupported(0))?;
        let bytes = self.bytes.get(&section).ok_or(unsupported(0))?;
        if old.labels.iter().any(|&(_, o)| o != 0) {
            return Err(unsupported(0));
        }
        // The fields in each function's code: relocated against its
        // procedure's symbol.
        let mut in_code: BTreeSet<u32> = BTreeSet::new();
        let mut moved = Vec::with_capacity(procedures.len());
        let mut maps = Vec::with_capacity(procedures.len());
        let mut functions_moved = Vec::with_capacity(procedures.len());
        let mut joined = Vec::new();
        for x in procedures {
            let (procedure, lines) = (x.procedure, x.lines);
            let f = x.functions[0];
            let range = self.functions[f]
                .debug
                .procedures
                .iter()
                .find(|p| p.section.0 == section && p.start == procedure)
                .ok_or(unsupported(procedure))?;
            let symbol = reference_at(old, procedure + 32)
                .map(|r| r.reference.referent)
                .ok_or(unsupported(procedure))?;
            for r in references_in(old, range.start, range.end) {
                if r.reference.referent == symbol
                    && r.reference.relation == Relation::SectionRelative
                {
                    in_code.insert(r.offset + range.start);
                }
            }
            let length = word(bytes, procedure + 16).ok_or(unsupported(procedure))?;
            let own = self.maps[f].as_ref().map_or(0, CodeMap::old_len);
            if x.functions.len() > 1 || length > own {
                let map = self.joined(&x.functions, length)?;
                joined.push(ProcedureMap {
                    functions: x.functions.clone(),
                    map: map.clone(),
                });
                maps.push(map);
            } else {
                let map = self.maps[f].as_ref().ok_or(unsupported(procedure))?;
                // A procedure shorter than the function (padding after
                // it, in the function's last block): its code alone.
                maps.push(if length < map.old_len() {
                    clipped(map, length).ok_or(unsupported(procedure))?
                } else {
                    map.clone()
                });
            }
            functions_moved.push((procedure, lines));
        }
        for (&(procedure, lines), map) in functions_moved.iter().zip(&maps) {
            moved.push(MovedFunction {
                procedure,
                lines,
                map,
            });
        }
        let rebuilt_procedures: Vec<RebuiltProcedure> = functions_moved
            .iter()
            .zip(&maps)
            .map(|(&(procedure, _), map)| RebuiltProcedure {
                section: SectionId(section),
                procedure,
                map: map.clone(),
            })
            .collect();
        let rebuilt = rebuild_debug_s(
            bytes,
            &moved,
            |at| in_code.contains(&at),
            |inlinee| inlinee_files.get(&inlinee).copied(),
        )
        .map_err(KeepReason::Debug)?;
        // The references, moved; their values out of the bytes.
        let mut new_bytes = rebuilt.bytes;
        let mut references = Vec::with_capacity(old.references.len());
        let mut moves = rebuilt.field_moves;
        moves.sort_unstable();
        for r in &old.references {
            let from = moves.partition_point(|m| m.old < r.offset);
            let mut found = false;
            for m in moves[from..].iter().take_while(|m| m.old == r.offset) {
                found = true;
                let mut reference = r.reference;
                if let DataField::Width(w) = r.field
                    && r.reference.relation != Relation::SectionIndex
                {
                    let at = m.new as usize;
                    let field = new_bytes
                        .get_mut(at..at + usize::from(w))
                        .ok_or(unsupported(m.new))?;
                    let mut value = [0u8; 8];
                    value[..usize::from(w)].copy_from_slice(field);
                    reference.addend = match w {
                        4 => {
                            i64::from(i32::from_le_bytes([value[0], value[1], value[2], value[3]]))
                        }
                        8 => i64::from_le_bytes(value),
                        _ => i64::from(u16::from_le_bytes([value[0], value[1]])),
                    };
                    field.fill(0);
                } else if let DataField::Width(w) = r.field {
                    let at = m.new as usize;
                    if let Some(field) = new_bytes.get_mut(at..at + usize::from(w)) {
                        field.fill(0);
                    }
                }
                references.push(DataReference {
                    offset: m.new,
                    field: r.field,
                    reference,
                });
            }
            if !found {
                return Err(unsupported(r.offset));
            }
        }
        references.sort_by_key(|r| r.offset);
        let s = &module.sections[section as usize];
        let kinds = match &s.format {
            SectionFormat::Coff(format) => {
                let mut kinds = format.kinds.clone();
                for k in &mut kinds {
                    if k.label.is_none() {
                        let from = moves.partition_point(|m| m.old < k.offset);
                        match moves.get(from) {
                            Some(m) if m.old == k.offset => k.offset = m.new,
                            _ => return Err(unsupported(k.offset)),
                        }
                    }
                }
                Some(kinds)
            }
            _ => None,
        };
        if !matches!(s.contents, Contents::Data(_)) {
            return Err(unsupported(0));
        }
        let update = DebugUpdate {
            bytes: new_bytes,
            references,
            kinds,
        };
        let by_procedure: BTreeMap<u32, usize> = procedures
            .iter()
            .map(|x| (x.procedure, x.functions[0]))
            .collect();
        Ok((
            DebugRebuilt {
                widenings: rebuilt
                    .widenings
                    .into_iter()
                    .filter_map(|(p, w)| by_procedure.get(&p).map(|&f| (f, w)))
                    .collect(),
                joined,
                procedures: rebuilt_procedures,
            },
            update,
        ))
    }
}

/// A new `.xdata` section for the function in `section`: in its COMDAT,
/// associated with it, if it is in one; its section symbol; and where the
/// symbol is (0).
/// `record` appended to `.xdata` section `place` (with a symbol in it and
/// the symbol's offset), and the `.pdata` entry at `entry` in section
/// `pdata` pointed at it.
fn point_at_record(
    module: &mut Module<'_>,
    place: (SectionId, SymbolId, u32),
    record: &[u8],
    pdata: SectionId,
    entry: u32,
) -> Result<(), KeepReason> {
    let (xdata, symbol, at) = place;
    if keeps_size(module, xdata) {
        return Err(KeepReason::Pinned);
    }
    let d = data_mut(module, xdata).ok_or(KeepReason::NoSymbol)?;
    let offset = append(d, record, Vec::new());
    let reference = Reference::new(
        Referent::Symbol(symbol),
        i64::from(offset) - i64::from(at),
        Relation::ImageRelative,
    );
    let d = data_mut(module, pdata).ok_or(KeepReason::Pdata)?;
    splice(d, entry + 4, &[0; 4], vec![image_relative(reference, 0)]);
    Ok(())
}

fn new_xdata(section: SectionId, module: &mut Module<'_>) -> Option<(SectionId, SymbolId, u32)> {
    use turbonop_coff::section_characteristics as scn;
    use turbonop_coff_object::{
        Aux, SectionDefinition, SectionId as CoffSectionId, SectionNumber, Symbol as Record,
    };
    let group = module
        .groups
        .iter()
        .position(|g| g.sections.contains(&section));
    let leader = group.and_then(|g| module.groups[g].sections.first().copied());
    let id = SectionId(u32::try_from(module.sections.len()).ok()?);
    let label = module.label();
    let mut flags = scn::CNT_INITIALIZED_DATA | scn::MEM_READ | 0x0030_0000;
    if group.is_some() {
        flags |= scn::LNK_COMDAT;
    }
    module.sections.push(crate::module::Section {
        name: alloc::borrow::Cow::Borrowed(b".xdata"),
        kind: crate::module::SectionKind::Unwind,
        alignment: 4,
        flags: u64::from(flags),
        contents: Contents::Data(Data {
            bytes: Vec::new(),
            references: Vec::new(),
            labels: vec![(label, 0)],
        }),
        format: SectionFormat::New,
    });
    let mut record = Record::new(
        &b".xdata"[..],
        0,
        SectionNumber::Section(CoffSectionId(id.0)),
        0,
        turbonop_coff::StorageClass::STATIC,
    );
    record.aux = Aux::Section(SectionDefinition {
        length: 0,
        relocations: 0,
        line_numbers: 0,
        checksum: 0,
        number: leader.map(|l| CoffSectionId(l.0)),
        selection: if leader.is_some() {
            turbonop_coff::ComdatSelection::ASSOCIATIVE
        } else {
            turbonop_coff::ComdatSelection(0)
        },
        unused: [0; 3],
    });
    let symbol = SymbolId(u32::try_from(module.symbols.len()).ok()?);
    module.symbols.push(crate::module::Symbol {
        name: alloc::borrow::Cow::Borrowed(b".xdata"),
        binding: crate::module::Binding::Local,
        definition: Definition::Label { section: id, label },
        format: crate::module::SymbolFormat::Coff(crate::coff::SymbolFormat { record }),
    });
    if let Some(g) = group {
        module.groups[g].sections.push(id);
    }
    Some((id, symbol, 0))
}

/// A `.debug$S` section's new contents ([`Rebuild::debug_section`]).
struct DebugUpdate {
    bytes: Vec<u8>,
    references: Vec<DataReference<AnyField>>,
    /// Its COFF format's relocation kinds, moved with their fields.
    kinds: Option<Vec<crate::pe::KindChoice>>,
}

impl DebugUpdate {
    /// `section`, given its new contents.
    fn apply(self, section: &mut Section<'_>) {
        if let (SectionFormat::Coff(format), Some(kinds)) = (&mut section.format, self.kinds) {
            format.kinds = kinds;
        }
        if let Contents::Data(d) = &mut section.contents {
            d.bytes = self.bytes;
            d.references = self.references;
        }
    }
}

/// What rebuilding `.debug$S` sections gives.
#[derive(Default)]
struct DebugRebuilt {
    /// The lexical blocks widened, by function.
    widenings: Vec<(usize, Widening)>,
    /// The joined maps of procedures over several functions.
    joined: Vec<ProcedureMap>,
    /// Every procedure rebuilt, and its map.
    procedures: Vec<RebuiltProcedure>,
}

/// A procedure whose records were rebuilt, and the map they were rebuilt
/// over: its function's, clipped to the procedure's length, or joined
/// from several functions'.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RebuiltProcedure {
    /// Its `.debug$S` section.
    pub section: SectionId,
    /// Its procedure record's offset there.
    pub procedure: u32,
    /// From the procedure's old start to its new one.
    pub map: CodeMap,
}

/// A procedure in a `.debug$S` section with a moved function's code.
#[derive(Clone)]
struct DebugProcedure {
    /// Its record's offset.
    procedure: u32,
    /// Its lines' subsection's offset.
    lines: Option<u32>,
    /// The functions whose code it covers, by old start; the first's
    /// debug information names it.
    functions: Vec<usize>,
}

/// A procedure whose code is several functions' (a parent and its
/// funclets, as LLVM writes them), and its code map, joined from theirs.
#[derive(Clone, Debug)]
pub struct ProcedureMap {
    /// The functions, by old start; the first's debug information names
    /// the procedure.
    pub functions: Vec<usize>,
    /// From the first function's old start to the new one's.
    pub map: CodeMap,
}

/// One function's run of entries in an FH3 IP-to-state map.
struct StateGroup {
    function: usize,
    /// (Offset in the function, state.)
    transitions: Vec<(u32, i32)>,
    /// The first entry's reference, for the new entries'.
    template: Reference,
}

/// `map` for the first `len` bytes of its old code only: the pieces cut
/// there, what came after them inserted bytes.
fn clipped(map: &CodeMap, len: u32) -> Option<CodeMap> {
    let pieces: Vec<CodePiece> = map
        .pieces()
        .iter()
        .filter(|p| p.old_start < len)
        .map(|p| CodePiece {
            len: p.len.min(len - p.old_start),
            ..*p
        })
        .collect();
    CodeMap::new(len, map.new_len(), pieces).ok()
}

/// Whether the prolog (`len` bytes from the start) is where it was.
fn prolog_kept(map: &CodeMap, len: u32) -> bool {
    len == 0
        || map.pieces().first().is_some_and(|p| {
            p.old_start == 0 && p.new_start == 0 && p.len >= len.min(map.old_len())
        })
}

/// Where the `len` bytes from old offset `start` went, if they are still
/// together: their new start.
fn moved_span(map: &CodeMap, start: u32, len: u32) -> Option<u32> {
    let end = (start + len).min(map.old_len());
    let new = map.new_offset(start)?;
    if end > start {
        let last = map.new_offset(end - 1)?;
        if last != new + (end - 1 - start) {
            return None;
        }
    }
    Some(new)
}

/// State ranges over old code, where their code is now: each state's
/// ranges mapped, a jump added taking the state of where it goes.
fn moved_states(map: &CodeMap, ranges: &[StateRange]) -> Vec<StateRange> {
    let mut by_state: BTreeMap<i32, Vec<(u32, u32)>> = BTreeMap::new();
    for r in ranges {
        by_state.entry(r.state).or_default().push((r.start, r.end));
    }
    let mut out = Vec::new();
    for (state, old) in by_state {
        let old = turbonop_codeview::rebuild::normalized(old);
        for (start, end) in map.new_ranges(&old, Inserted::Continuing) {
            out.push(StateRange { start, end, state });
        }
    }
    out
}
