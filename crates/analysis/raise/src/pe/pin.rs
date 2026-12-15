//! What tiers B and C must keep in place to move code
//! (docs/raising-images.md, *Moving in tiers B and C*): every piece of
//! data, and every piece of code that something the inference couldn't
//! account for may point into. Lowering keeps a pinned piece at its RVA
//! ([`PieceFormat::pinned`](super::PieceFormat::pinned)) and lays the rest
//! around it; layer 3 keeps a pinned piece's functions in their order.
//!
//! A piece of code is pinned when:
//!
//! - the image has no base relocations: no absolute address is known, so
//!   nothing moves ([`PinReason::NotRelocatable`]);
//! - it didn't raise as code: it is data ([`PinReason::Data`]);
//! - a reference the inference doesn't vouch for may name it
//!   ([`PinReason::Uncertain`], by [`Trust`]): one of two pieces at a
//!   boundary pins both, and an ARM64 `ADRP` every piece its page
//!   overlaps. (Where such a reference is doesn't matter: what it names
//!   keeps its place, so its field is written as it was, wherever it is.)
//! - a 32-bit word in data that no reference's field covers lands in it,
//!   read as an RVA ([`PinReason::Value`]): a table no format defines may
//!   hold its address. Only where a code address may be (docs/
//!   raising-images.md, *Free to move*): never inside an instruction (no
//!   table names a place there); where code is entered (a piece's start, a
//!   direct branch's target, the instruction after a transfer or a call),
//!   as every table outside `.xdata` that isn't read names code; any
//!   instruction's start in `.xdata`, where an exception handler's tables
//!   that inference didn't read may name a range's bounds; and a piece's
//!   end. Words are read aligned, and at every byte only in `.xdata` where
//!   some handler's data wasn't read (FH4's compressed tables hold RVAs
//!   unaligned; x86 has no FH4);
//! - code kept as data names it with a PC-relative operand no reference
//!   accounts for ([`PinReason::Operand`]);
//! - x64 and x86: an instruction's 32-bit immediate or displacement (not
//!   RIP-relative) lands in it, read as an RVA ([`PinReason::Immediate`]):
//!   code may add the image's base to it;
//! - it holds an indirect jump through a register
//!   ([`PinReason::IndirectJump`]): its targets may come from a table of
//!   distances (LLVM's, MSVC's on ARM64), which name no address, unless
//!   inference found its table ([`JumpTable`](super::JumpTable): x64
//!   LLVM's, bounded);
//! - code runs on from it into the next piece, or into it from the one
//!   before ([`PinReason::FallThrough`]): both stay where they are. (Its
//!   last instruction but padding `nop`s decides: LLVM pads with them.)

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use turbonop_coff::Machine;
use turbonop_coff::relocation::arm64;
use turbonop_coff::section_characteristics as scn;
use turbonop_core::Rva;
use turbonop_isa::Certainty;
use turbonop_pe_image::ImageFile;

use super::functions::{ImageFunctions, ModuleDebug};
use super::infer::{Confidence, Inference};
use super::{ImageReference, PieceFormat};
use crate::error::RaiseError;
use crate::function::FunctionError;
use crate::module::{Contents, FormatData, Module, SectionFormat};

/// Which inferred references moving code relies on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Trust {
    /// Only certain ones: a reference that is one of two, or likely, pins
    /// what it may name.
    #[default]
    Certain,
    /// Likely ones and one of two too: they move code as certain ones do.
    Likely,
}

/// Why a piece is pinned.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PinReason {
    /// The image has no base relocations.
    NotRelocatable,
    /// It is data, or code that didn't raise as code.
    Data,
    /// A reference that may name it isn't trusted.
    Uncertain,
    /// A word in data, which no reference accounts for, lands in it.
    Value,
    /// Code kept as data names it with an operand no reference accounts
    /// for.
    Operand,
    /// An instruction's immediate or displacement lands in it.
    Immediate,
    /// It holds an indirect jump whose targets aren't known.
    IndirectJump,
    /// Code falls through between it and its neighbour.
    FallThrough,
}

impl fmt::Display for PinReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PinReason::NotRelocatable => "the image has no base relocations",
            PinReason::Data => "it didn't raise as code",
            PinReason::Uncertain => "a reference that may name it isn't certain",
            PinReason::Value => "a word in data no reference accounts for lands in it",
            PinReason::Operand => "code kept as data names it",
            PinReason::Immediate => "an instruction's immediate or displacement lands in it",
            PinReason::IndirectJump => "an indirect jump whose targets aren't known",
            PinReason::FallThrough => "code falls through between it and its neighbour",
        })
    }
}

/// What was pinned: each piece's reason, by the module's section order
/// (`None` for a piece that may move).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pinning {
    /// Each piece's reason, if it is pinned (the first found).
    pub reasons: Vec<Option<PinReason>>,
    /// Each pinned piece's cause, by RVA: the field, data word, or
    /// instruction that pinned it (0 where nothing in particular did:
    /// [`PinReason::Data`], [`PinReason::NotRelocatable`]).
    pub causes: Vec<u32>,
    /// Whether each piece is in a code section.
    pub code: Vec<bool>,
}

impl Pinning {
    /// How many pieces of code there are, and how many are pinned for
    /// each reason.
    #[must_use]
    pub fn code_counts(&self) -> (usize, BTreeMap<PinReason, usize>) {
        let mut by = BTreeMap::new();
        let mut n = 0;
        for (r, &code) in self.reasons.iter().zip(&self.code) {
            if !code {
                continue;
            }
            n += 1;
            if let Some(r) = r {
                *by.entry(*r).or_default() += 1;
            }
        }
        (n, by)
    }

    /// Whether piece `k` is pinned.
    #[must_use]
    pub fn is_pinned(&self, k: usize) -> bool {
        self.reasons.get(k).is_some_and(Option::is_some)
    }

    /// Pins piece `k` for `reason`, caused by what is at `cause` (a piece
    /// pinned keeps its first); whether it wasn't pinned before.
    pub(super) fn set(&mut self, k: usize, reason: PinReason, cause: u32) -> bool {
        if let Some(slot) = self.reasons.get_mut(k)
            && slot.is_none()
        {
            *slot = Some(reason);
            if let Some(c) = self.causes.get_mut(k) {
                *c = cause;
            }
            return true;
        }
        false
    }

    /// Sets each piece's [`PieceFormat::pinned`] in `module`.
    pub(super) fn apply(&self, module: &mut Module<'_>) {
        for (k, s) in module.sections.iter_mut().enumerate() {
            if let SectionFormat::Pe(PieceFormat { pinned, .. }) = &mut s.format {
                *pinned = self.is_pinned(k);
            }
        }
    }
}

/// Why an image couldn't be raised for moving ([`raise_for_moving`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MoveError {
    /// It doesn't raise.
    Raise(RaiseError),
    /// It doesn't raise to functions.
    Functions(FunctionError),
}

impl fmt::Display for MoveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MoveError::Raise(e) => write!(f, "doesn't raise: {e}"),
            MoveError::Functions(e) => write!(f, "doesn't raise to functions: {e}"),
        }
    }
}

impl core::error::Error for MoveError {}

/// How many pieces of code [`raise_for_moving`] keeps as data before it
/// gives up: each takes a raise of the whole image.
const AS_DATA: usize = 32;

/// The image `data` raised from `inference` (tier B or C) to be moved:
/// raised ([`raise_inferred`](super::raise_inferred)), pinned ([`pin`],
/// trusting `trust`), and raised to functions ([`ImageFunctions::new`],
/// with its PDB's `modules`, in tier B). A piece of code that layer 3
/// can't raise to functions (a function that starts inside an
/// instruction, where tier C's decoding and `.pdata` disagree) is kept as
/// data, and so pinned ([`Inference::as_data`]), and the image raised
/// again.
///
/// # Errors
///
/// [`MoveError`]: it doesn't raise, or it doesn't raise to functions
/// with a piece of code to blame, or with more than 32 kept as data.
pub fn raise_for_moving<'data>(
    data: &'data [u8],
    inference: &mut Inference<'data>,
    modules: &[ModuleDebug],
    trust: Trust,
) -> Result<(ImageFunctions<'data>, Pinning), MoveError> {
    loop {
        let mut module = super::raise_inferred(data, inference).map_err(MoveError::Raise)?;
        let pinning = pin(data, inference, &mut module, trust).map_err(MoveError::Raise)?;
        let pieces: Vec<Option<(u32, bool)>> = module
            .sections
            .iter()
            .map(|s| match &s.format {
                SectionFormat::Pe(p) => Some((p.rva, matches!(s.contents, Contents::Code(_)))),
                _ => None,
            })
            .collect();
        match ImageFunctions::new(module, modules) {
            Ok(functions) => return Ok((functions, pinning)),
            Err(e) => {
                let section = match e {
                    FunctionError::Layout { section }
                    | FunctionError::Overlap { section, .. }
                    | FunctionError::Boundary { section, .. }
                    | FunctionError::Reference { section, .. } => Some(section),
                    _ => None,
                };
                let rva = section
                    .and_then(|s| pieces.get(s.0 as usize).copied().flatten())
                    .filter(|&(_, code)| code)
                    .map(|(rva, _)| rva);
                match rva {
                    Some(rva)
                        if inference.as_data.len() < AS_DATA
                            && inference.as_data.binary_search(&rva).is_err() =>
                    {
                        let at = inference.as_data.partition_point(|&r| r < rva);
                        inference.as_data.insert(at, rva);
                    }
                    _ => return Err(MoveError::Functions(e)),
                }
            }
        }
    }
}

/// The pieces' places: each one's RVA, size, and index, by RVA.
struct Places {
    by_rva: Vec<(u32, u32, usize)>,
}

impl Places {
    /// The piece holding `rva`.
    fn holding(&self, rva: u32) -> Option<usize> {
        let i = self.by_rva.partition_point(|p| p.0 <= rva).checked_sub(1)?;
        let (start, size, k) = self.by_rva[i];
        (rva < start.saturating_add(size)).then_some(k)
    }

    /// The pieces a value of `rva` may name: the one holding it, and the
    /// one it ends.
    fn named(&self, rva: u32) -> impl Iterator<Item = usize> + '_ {
        let ends = rva.checked_sub(1).and_then(|r| self.holding(r));
        self.holding(rva).into_iter().chain(ends)
    }

    /// Whether piece `k` ends at `rva`.
    fn ends(&self, k: usize, rva: u32) -> bool {
        rva.checked_sub(1)
            .and_then(|r| self.holding(r))
            .is_some_and(|j| j == k && self.holding(rva) != Some(k))
    }

    /// The pieces overlapping `from..to`.
    fn overlapping(&self, from: u32, to: u32) -> impl Iterator<Item = usize> + '_ {
        let i = self
            .by_rva
            .partition_point(|p| p.0.saturating_add(p.1) <= from);
        self.by_rva[i..]
            .iter()
            .take_while(move |p| p.0 < to)
            .map(|p| p.2)
    }
}

/// Fields that references cover: (site, width), sorted by site.
struct Fields(Vec<(u32, u32)>);

impl Fields {
    /// Whether a field covers any of `at..at + len`.
    fn covers(&self, at: u32, len: u32) -> bool {
        let i = self.0.partition_point(|f| f.0.saturating_add(f.1) <= at);
        self.0.get(i).is_some_and(|f| f.0 < at.saturating_add(len))
    }
}

/// Pins `module` (raised in tier B or C from the image `data` and
/// `inference`, by [`raise_inferred`](super::raise_inferred)) for moving:
/// sets each piece's [`pinned`](PieceFormat::pinned), and says why each
/// was. Everything is computed on every core.
///
/// # Errors
///
/// [`RaiseError`]: the image doesn't read, or the inference's references
/// don't (as [`raise_inferred`](super::raise_inferred)).
pub fn pin(
    data: &[u8],
    inference: &Inference<'_>,
    module: &mut Module<'_>,
    trust: Trust,
) -> Result<Pinning, RaiseError> {
    let FormatData::Pe(format) = &module.format else {
        return Ok(Pinning::default());
    };
    let file = ImageFile::parse(data)?;
    let machine = Machine(format.image.headers.machine);
    let relocatable = format.relocatable;
    let n = module.sections.len();
    let mut pinning = Pinning {
        reasons: vec![None; n],
        causes: vec![0; n],
        code: vec![false; n],
    };
    let mut by_rva = Vec::with_capacity(n);
    // Pieces of data (code kept as data among them), and pieces of code.
    let mut data_pieces = Vec::new();
    let mut code_pieces = Vec::new();
    let mut kept_as_data = Vec::new();
    for (k, s) in module.sections.iter().enumerate() {
        let SectionFormat::Pe(p) = &s.format else {
            continue;
        };
        by_rva.push((p.rva, p.size, k));
        let code = format
            .image
            .sections
            .get(usize::from(p.output))
            .is_some_and(|o| o.characteristics & (scn::CNT_CODE | scn::MEM_EXECUTE) != 0);
        pinning.code[k] = code;
        match &s.contents {
            Contents::Code(_) => {
                code_pieces.push((k, p.rva, p.size, true));
                if !relocatable {
                    pinning.set(k, PinReason::NotRelocatable, 0);
                }
            }
            Contents::Data(_) => {
                pinning.set(k, PinReason::Data, 0);
                data_pieces.push((p.rva, p.size));
                if code {
                    kept_as_data.push((p.rva, p.size));
                    code_pieces.push((k, p.rva, p.size, false));
                }
            }
            Contents::Uninitialized(_) => {
                pinning.set(k, PinReason::Data, 0);
            }
        }
    }
    by_rva.sort_unstable();
    let places = Places { by_rva };
    // (Only pieces of code that may move can be pinned below.)
    let is_code: Vec<bool> = module
        .sections
        .iter()
        .map(|s| matches!(s.contents, Contents::Code(_)))
        .collect();
    let pin_code = |pinning: &mut Pinning, k: usize, reason: PinReason, cause: u32| {
        if is_code.get(k).copied().unwrap_or(false) {
            pinning.set(k, reason, cause);
        }
    };

    // What references the inference doesn't vouch for may name.
    let references = super::inferred_references(data, inference)?;
    let confidence: BTreeMap<u32, Confidence> = inference
        .inferred
        .iter()
        .map(|i| (i.record.site, i.confidence))
        .collect();
    let trusted = |r: &ImageReference| match trust {
        Trust::Likely => true,
        Trust::Certain => {
            r.certainty == Certainty::Certain
                && confidence
                    .get(&r.site)
                    .is_none_or(|&c| c == Confidence::Certain)
        }
    };
    for r in references.iter().filter(|r| !trusted(r)) {
        let Ok(point) = u32::try_from(i64::from(r.target) + r.addend) else {
            continue;
        };
        if machine == Machine::ARM64 && r.kind == arm64::PAGEBASE_REL21 {
            let page = point & !0xFFF;
            let hit: Vec<usize> = places
                .overlapping(page, page.saturating_add(0x1000))
                .collect();
            for k in hit {
                pin_code(&mut pinning, k, PinReason::Uncertain, r.site);
            }
        }
        let named: Vec<usize> = places.named(point).chain(places.named(r.target)).collect();
        for k in named {
            pin_code(&mut pinning, k, PinReason::Uncertain, r.site);
        }
    }

    let mut fields: Vec<(u32, u32)> = references.iter().map(|r| (r.site, r.width)).collect();
    fields.sort_unstable();
    let fields = Fields(fields);
    let code_ranges: Vec<(u32, u32)> = format
        .image
        .sections
        .iter()
        .filter(|o| o.characteristics & (scn::CNT_CODE | scn::MEM_EXECUTE) != 0)
        .map(|o| {
            (
                o.virtual_address,
                o.virtual_address.saturating_add(o.extent()),
            )
        })
        .collect();
    let in_code = |v: u32| code_ranges.iter().any(|&(a, b)| a <= v && v <= b);

    // Each piece of code (kept as data or not) in a linear sweep, the
    // spans of data inference found in it skipped: where its instructions
    // start; x64's and x86's immediates and displacements, read as RVAs;
    // register-indirect jumps; and whether it runs on into the piece after
    // it.
    let scans = turbonop_par::map_balanced(&code_pieces, 1, |&(_, rva, size, _)| {
        file.bytes_at_rva(Rva(rva), size).ok().map(|bytes| {
            let from = inference.data.partition_point(|d| d.1 <= rva);
            let spans: Vec<(u32, u32)> = inference.data[from..]
                .iter()
                .take_while(|d| d.0 < rva.saturating_add(size))
                .map(|d| (d.0.saturating_sub(rva), d.1.saturating_sub(rva).min(size)))
                .collect();
            scan(bytes, machine, &spans)
        })
    });
    // Where a code address may land in each piece of code that raised as
    // code: its instructions' starts, and where code is entered (each
    // anywhere in data inside it).
    let mut starts: BTreeMap<usize, (u32, &[u64], &[u64])> = BTreeMap::new();
    for (&(k, rva, _, raised), scan) in code_pieces.iter().zip(&scans) {
        if raised && let Some(scan) = scan {
            starts.insert(k, (rva, &scan.starts[..], &scan.blocks[..]));
        }
    }
    // Whether `v` may be a code address that names piece `k`: where code
    // is entered in it (`entered`), else an instruction's start; or its end
    // (a range's end). Code is never entered inside an instruction, and no
    // table a compiler or linker makes names one there; one that names
    // where code isn't entered names a range's bound, which only the
    // tables of a handler not followed here hold among those not read.
    let names = |k: usize, v: u32, entered: bool| match starts.get(&k) {
        Some(&(rva, instructions, blocks)) => v.checked_sub(rva).is_some_and(|o| {
            is_start(if entered { blocks } else { instructions }, o) || places.ends(k, v)
        }),
        None => true,
    };
    // Unaligned words: only where some handler's data wasn't followed, and
    // there only in `.xdata`, where the POGO entry gives its groups (FH4's
    // compressed tables, in `.xdata`, hold RVAs unaligned; no other table
    // known here does, and every handler's data known here is read; x86
    // has no FH4).
    let xdata: Vec<(u32, u32)> = if machine != Machine::I386 && inference.unread_tables > 0 {
        let groups: Vec<(u32, u32, &[u8])> = file
            .debug_entries()
            .find_map(|e| e.pogo())
            .map(|p| p.groups().map(|g| (g.rva.get(), g.size, g.name)).collect())
            .unwrap_or_default();
        if groups.is_empty() {
            vec![(0, u32::MAX)]
        } else {
            groups
                .iter()
                .filter(|g| g.2.starts_with(b".xdata"))
                .map(|g| (g.0, g.0.saturating_add(g.1)))
                .collect()
        }
    } else {
        Vec::new()
    };
    let unaligned = |at: u32| xdata.iter().any(|&(a, b)| a <= at && at < b);

    // Words in data no reference accounts for, read as RVAs: aligned, or
    // (where some handler's data wasn't followed) at every byte.
    let landed = turbonop_par::map_balanced(&data_pieces, 4, |&(rva, size)| {
        let Ok(bytes) = file.bytes_at_rva(Rva(rva), size) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (j, w) in bytes.windows(4).enumerate() {
            let at = rva + u32::try_from(j).unwrap_or(0);
            if at % 4 != 0 && !unaligned(at) {
                continue;
            }
            let v = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
            if !in_code(v) {
                continue;
            }
            if !fields.covers(at, 4) {
                out.push((at, v));
            }
        }
        out
    });
    for (at, v) in landed.into_iter().flatten() {
        let entered = !unaligned(at);
        let named: Vec<usize> = places.named(v).filter(|&k| names(k, v, entered)).collect();
        for k in named {
            pin_code(&mut pinning, k, PinReason::Value, at);
        }
    }

    // Operands of code kept as data that no reference accounts for.
    let operands = turbonop_par::map_balanced(&kept_as_data, 1, |&(rva, size)| {
        let Ok(bytes) = file.bytes_at_rva(Rva(rva), size) else {
            return Vec::new();
        };
        operand_targets(bytes, rva, machine, &|at, len| fields.covers(at, len))
    });
    for (site, from, to) in operands.into_iter().flatten() {
        let hit: Vec<usize> = places.overlapping(from, to.max(from + 1)).collect();
        for k in hit {
            pin_code(&mut pinning, k, PinReason::Operand, site);
        }
    }

    let mut runs_on = Vec::new();
    for (&(k, rva, size, raised), scan) in code_pieces.iter().zip(&scans) {
        let Some(scan) = scan else {
            // (Bytes the file doesn't hold: zero-fill, which runs on.)
            runs_on.push((k, rva.saturating_add(size)));
            continue;
        };
        if raised
            && let Some(at) = scan.indirect.iter().copied().find(|&at| {
                let jump = rva.saturating_add(at);
                inference
                    .jump_tables
                    .binary_search_by_key(&jump, |t| t.jump)
                    .is_err()
            })
        {
            pinning.set(k, PinReason::IndirectJump, rva.saturating_add(at));
        }
        for &(at, v) in scan.constants.iter().filter(|&&(_, v)| in_code(v)) {
            let named: Vec<usize> = places.named(v).filter(|&j| names(j, v, false)).collect();
            for j in named {
                pin_code(
                    &mut pinning,
                    j,
                    PinReason::Immediate,
                    rva.saturating_add(at),
                );
            }
        }
        if scan.runs_on {
            runs_on.push((k, rva.saturating_add(size)));
        }
    }
    // Code that runs on into the next piece: both stay where they are.
    for (k, end) in runs_on {
        if let Some(next) = places.holding(end)
            && pinning.code.get(next).copied().unwrap_or(false)
        {
            pinning.set(k, PinReason::FallThrough, end);
            pinning.set(next, PinReason::FallThrough, end);
        }
    }

    pinning.apply(module);
    Ok(pinning)
}

/// What a linear sweep of a piece of code finds.
struct Scan {
    /// x64 and x86: each 32-bit immediate (an immediate of 4 bytes or
    /// more whose high bits are 0) and each 32-bit displacement that isn't
    /// RIP-relative, with its instruction's offset: values that could be
    /// RVAs.
    constants: Vec<(u32, u32)>,
    /// The offset of each indirect jump through a register (x64's
    /// `jmp reg`, ARM64's `br` and its kinds) that the instruction before
    /// it didn't load whole from memory: its target may be computed from a
    /// table of distances, which name no address. (One loaded whole is a
    /// pointer: an absolute address, which a base relocation accounts for,
    /// or a pointer the program made.)
    indirect: Vec<u32>,
    /// Whether its last instruction may run on past its end: it isn't a
    /// jump, a return, or a trap, or the sweep doesn't end at its end.
    /// ARM64's zero words (code's fill, `UDF #0`) don't run on.
    runs_on: bool,
    /// Where a code address may land, a bit for each byte: each
    /// instruction's start (ARM64: each word), and every byte of the spans
    /// of data given, or every byte from a byte that doesn't decode on.
    starts: Vec<u64>,
    /// Where code may be entered, a bit for each byte: its start, each
    /// direct branch's target in it, and each instruction after a
    /// transfer of control (a call's return address among them); and, as
    /// [`starts`](Self::starts), the spans of data and what doesn't decode.
    blocks: Vec<u64>,
}

/// Whether bit `o` of `bits` is set.
fn is_start(bits: &[u64], o: u32) -> bool {
    bits.get((o / 64) as usize)
        .is_some_and(|w| w >> (o % 64) & 1 != 0)
}

/// Sets bits `from..to` of `bits`.
fn set_starts(bits: &mut [u64], from: usize, to: usize) {
    for o in from..to.min(bits.len() * 64) {
        bits[o / 64] |= 1 << (o % 64);
    }
}

/// The code `bytes` swept from their start, decoded as `machine`'s, the
/// spans of data in it (`spans`: offsets, sorted) skipped.
fn scan(bytes: &[u8], machine: Machine, spans: &[(u32, u32)]) -> Scan {
    use turbonop_isa::{FlowKind, Target};
    let mut out = Scan {
        constants: Vec::new(),
        indirect: Vec::new(),
        runs_on: !bytes.is_empty(),
        starts: vec![0; bytes.len().div_ceil(64)],
        blocks: vec![0; bytes.len().div_ceil(64)],
    };
    for &(a, b) in spans {
        set_starts(&mut out.starts, a as usize, b as usize);
        set_starts(&mut out.blocks, a as usize, b as usize);
    }
    set_starts(&mut out.blocks, 0, 1);
    // (Where decoding first failed: from there on, every byte may start
    // an instruction.)
    let mut unknown: Option<usize> = None;
    // A transfer of control at `at`, `len` long, with `flow` (at 0): the
    // blocks it starts.
    let transfer =
        |blocks: &mut Vec<u64>, at: usize, len: usize, flow: &turbonop_isa::ControlFlow| {
            if flow.kind != FlowKind::Next {
                set_starts(blocks, at + len, at + len + 1);
            }
            if let Target::Direct(d) = flow.target {
                let t = (at as u64).wrapping_add(d);
                if let Ok(t) = usize::try_from(t) {
                    set_starts(blocks, t, t + 1);
                }
            }
        };
    // (The span of data at or after `at`, if `at` is in one: its end.)
    let span_end = |at: usize| {
        spans
            .iter()
            .find(|&&(a, b)| (a as usize) <= at && at < b as usize)
            .map(|&(_, b)| b as usize)
    };
    if machine == Machine::AMD64 || machine == Machine::I386 {
        use turbonop_x86::{MemorySize, Mnemonic, Mode, Operand, decode};
        let (mode, pointer) = if machine == Machine::I386 {
            (Mode::Bits32, MemorySize::Dword)
        } else {
            (Mode::Bits64, MemorySize::Qword)
        };
        let mut at = 0usize;
        let mut last = true;
        // (The register the instruction before loaded whole from memory.)
        let mut loaded = None;
        while at < bytes.len() {
            if let Some(end) = span_end(at) {
                at = end;
                loaded = None;
                continue;
            }
            let Ok(i) = decode(&bytes[at..], mode) else {
                // (From here on, where instructions start isn't known.)
                unknown.get_or_insert(at);
                at += 1;
                last = true;
                loaded = None;
                continue;
            };
            set_starts(&mut out.starts, at, at + 1);
            let flow = i.flow(0);
            transfer(&mut out.blocks, at, i.len().max(1), &flow);
            let operands = i.operands();
            let ops = operands.as_slice();
            let offset = u32::try_from(at).unwrap_or(u32::MAX);
            for op in ops {
                match op {
                    Operand::Immediate(m) if m.size >= 4 => {
                        if let Ok(v) = u32::try_from(m.value) {
                            out.constants.push((offset, v));
                        }
                    }
                    Operand::Memory(m) if !m.is_rip_relative() && m.displacement_size == 4 => {
                        if let Ok(v) = u32::try_from(m.displacement) {
                            out.constants.push((offset, v));
                        }
                    }
                    _ => {}
                }
            }
            if flow.kind == FlowKind::Jump && flow.target == Target::Indirect {
                let through = ops.iter().find_map(|o| match o {
                    Operand::Register(r) => Some(*r),
                    _ => None,
                });
                if through.is_some() && through != loaded {
                    out.indirect.push(offset);
                }
            }
            loaded = match ops {
                [Operand::Register(r), Operand::Memory(m), ..]
                    if i.mnemonic() == Mnemonic::Mov && m.size == pointer =>
                {
                    Some(*r)
                }
                _ => None,
            };
            // (Padding after the last instruction, LLVM's multi-byte
            // `nop`s, doesn't run on: what it follows decides.)
            if i.mnemonic() != Mnemonic::Nop {
                last = flow.falls_through();
            }
            at += i.len().max(1);
        }
        out.runs_on = at != bytes.len() || last;
        if let Some(from) = unknown {
            set_starts(&mut out.starts, from, bytes.len());
            set_starts(&mut out.blocks, from, bytes.len());
        }
    } else {
        let (words, rest) = bytes.as_chunks::<4>();
        let tail = !rest.is_empty();
        let mut last = false;
        // (The register the instruction before loaded whole from memory.)
        let mut loaded = None;
        for (j, w) in words.iter().enumerate() {
            set_starts(&mut out.starts, 4 * j, 4 * j + 1);
            let w = u32::from_le_bytes(*w);
            let offset = u32::try_from(4 * j).unwrap_or(u32::MAX);
            if w == 0 {
                last = false;
                loaded = None;
                continue;
            }
            // (`NOP` padding: what it follows decides.)
            if w == ARM64_NOP {
                loaded = None;
                continue;
            }
            match turbonop_arm64::decode(w) {
                Ok(i) => {
                    let flow = i.flow(0);
                    transfer(&mut out.blocks, 4 * j, 4, &flow);
                    // (`BR Xn` through what was loaded is a pointer's.)
                    let br = (w & 0xFFFF_FC1F == 0xD61F_0000).then_some((w >> 5) & 0x1F);
                    if flow.kind == FlowKind::Jump
                        && flow.target == Target::Indirect
                        && (br.is_none() || br != loaded)
                    {
                        out.indirect.push(offset);
                    }
                    last = flow.falls_through();
                }
                Err(_) => {
                    // (A word that isn't an instruction: data, maybe, which
                    // code may name anywhere.)
                    set_starts(&mut out.blocks, 4 * j, 4 * j + 4);
                    last = true;
                }
            }
            loaded = arm64_load64(w);
        }
        out.runs_on = last || tail;
    }
    out
}

/// ARM64's `NOP`.
const ARM64_NOP: u32 = 0xD503_201F;

/// The register an ARM64 instruction `w` loads 64 bits into from memory:
/// `LDR` (immediate, unsigned or pre- or post-indexed; register; literal)
/// and `LDUR`, of an `X` register.
fn arm64_load64(w: u32) -> Option<u32> {
    let load = w & 0xFFC0_0000 == 0xF940_0000
        || w & 0xFFE0_0C00 == 0xF860_0800
        || w & 0xFF00_0000 == 0x5800_0000
        || w & 0xFFE0_0C00 == 0xF840_0000
        || w & 0xFFE0_0400 == 0xF840_0400;
    load.then_some(w & 0x1F)
}

/// The places (as ranges: an `ADRP`'s page, after the instruction's RVA)
/// that the PC-relative operands
/// in `code` (at `rva`) name where no reference covers their instruction
/// (`covered`): x86's branches and x64's RIP-relative operands, decoded in a
/// linear sweep from each byte that starts an instruction; ARM64's
/// branches, `ADR`s, and `ADRP`s, word by word.
fn operand_targets(
    code: &[u8],
    rva: u32,
    machine: Machine,
    covered: &dyn Fn(u32, u32) -> bool,
) -> Vec<(u32, u32, u32)> {
    let mut out = Vec::new();
    let to_u32 = |v: i64| u32::try_from(v).ok();
    if machine == Machine::AMD64 || machine == Machine::I386 {
        use turbonop_x86::{Mode, Operand, decode};
        let mode = if machine == Machine::I386 {
            Mode::Bits32
        } else {
            Mode::Bits64
        };
        let mut at = 0usize;
        while at < code.len() {
            let Ok(i) = decode(&code[at..], mode) else {
                at += 1;
                continue;
            };
            let n = i.len().max(1);
            let here = rva + u32::try_from(at).unwrap_or(0);
            let next = i64::from(here) + i64::try_from(n).unwrap_or(0);
            if !covered(here, u32::try_from(n).unwrap_or(1)) {
                for op in i.operands().as_slice() {
                    let target = match op {
                        Operand::Relative(r) => {
                            i64::try_from(r.target(u64::try_from(next).unwrap_or(0))).ok()
                        }
                        Operand::Memory(m) if m.is_rip_relative() => Some(next + m.displacement),
                        _ => None,
                    };
                    if let Some(t) = target.and_then(to_u32) {
                        out.push((here, t, t.saturating_add(1)));
                    }
                }
            }
            at += n;
        }
    } else {
        let skip = (rva.wrapping_neg() & 3) as usize;
        for (j, w) in code
            .get(skip..)
            .unwrap_or(&[])
            .as_chunks::<4>()
            .0
            .iter()
            .enumerate()
        {
            let w = u32::from_le_bytes(*w);
            let pc = rva + u32::try_from(skip + 4 * j).unwrap_or(0);
            if covered(pc, 4) {
                continue;
            }
            if let Some((t, len)) = arm64_target(w, pc)
                && let Some(t) = to_u32(t)
            {
                out.push((pc, t, t.saturating_add(len)));
            }
        }
    }
    out
}

/// What an ARM64 instruction `w` at `pc` names PC-relatively, and how much
/// of it (an `ADRP`'s page): `B`/`BL`, `B.cond`, `CBZ`/`CBNZ`,
/// `TBZ`/`TBNZ`, `ADR`, `ADRP`.
fn arm64_target(w: u32, pc: u32) -> Option<(i64, u32)> {
    let sext = |v: u32, bits: u32| -> i64 {
        let v = i64::from(v);
        if v & (1 << (bits - 1)) != 0 {
            v - (1 << bits)
        } else {
            v
        }
    };
    let imm21 = ((w >> 5) & 0x7_FFFF) << 2 | ((w >> 29) & 3);
    if w & 0x7C00_0000 == 0x1400_0000 {
        Some((i64::from(pc) + 4 * sext(w & 0x03FF_FFFF, 26), 1))
    } else if w & 0xFF00_0010 == 0x5400_0000 || w & 0x7E00_0000 == 0x3400_0000 {
        Some((i64::from(pc) + 4 * sext((w >> 5) & 0x7_FFFF, 19), 1))
    } else if w & 0x7E00_0000 == 0x3600_0000 {
        Some((i64::from(pc) + 4 * sext((w >> 5) & 0x3FFF, 14), 1))
    } else if w & 0x9F00_0000 == 0x1000_0000 {
        Some((i64::from(pc) + sext(imm21, 21), 1))
    } else if w & 0x9F00_0000 == 0x9000_0000 {
        Some((i64::from(pc & !0xFFF) + 4096 * sext(imm21, 21), 0x1000))
    } else {
        None
    }
}
