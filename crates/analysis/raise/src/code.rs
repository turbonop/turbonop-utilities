//! Code sections: bytes and relocations to [`Code`], each instruction
//! checked to encode back to its own bytes, and back.
//!
//! Raising decodes the bytes in order, starting again at every symbol (an
//! anchor) and after every span forced to be data, with a symbolizer that
//! answers from the relocations: a field a relocation starts at is that
//! relocation's reference; an address the instruction computes from its
//! own is a label (before an instruction, inside one as its label and how
//! far in, or in data). Each instruction is then encoded at its place, its
//! labels where they are, and each fixup's relocation type (through the
//! map backwards) and addend written in: it must give its own bytes, and
//! account for every relocation it overlaps. One that doesn't, and bytes
//! that don't decode, are data, with their relocations as references. A
//! relocation of a data type found in data makes the bytes it covers data
//! from the start, and the section is decoded again (a jump table in
//! `.text`, which decoding would otherwise run through into the code after
//! it). Last, the whole section is lowered and must be the bytes and
//! relocations it was; if not, the caller keeps it as data.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};

use turbonop_isa::{
    Certainty, Encode, Fixup, Label, Reference, Referent, Relation, Resolver, SectionId, SymbolId,
    Symbolizer,
};
use turbonop_isa_any::{AnyField, AnyIsa};
use turbonop_isa_code::any::{AnyEncode, VisitCode};
use turbonop_isa_code::{AnyCode, Code, Data, DataField, DataReference, Item};

use crate::error::LowerError;
use crate::relocation::{Mapping, RelocationMap, pc_after};

/// A relocation of a section, its type mapped.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Located {
    /// Its field's offset in the section.
    pub offset: u32,
    /// The symbol it names.
    pub symbol: SymbolId,
    /// Its type.
    pub kind: u16,
    /// Its type's mapping.
    pub mapping: &'static Mapping,
    /// Its addend, as the bytes hold it.
    pub addend: i64,
    /// Whether a relocation said so, or it was inferred (an image raised
    /// without its FIXUP stream).
    pub certainty: Certainty,
}

impl Located {
    /// The end of its field.
    pub fn end(&self) -> u32 {
        self.offset.saturating_add(self.mapping.addend.width())
    }
}

/// A relocation type a reference is lowered to where the map's first for
/// its field isn't the one it had: at `offset` bytes from `label` (from
/// the section's start if `None`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KindChoice {
    /// The label the offset is from.
    pub label: Option<Label>,
    /// The field's offset from the label.
    pub offset: u32,
    /// The type.
    pub kind: u16,
}

/// How much more a reference's addend is than its relocation's: where its
/// field's PC is past where its type's is (a `REL32` in an instruction
/// with an immediate after the displacement).
pub(crate) fn bias(field: DataField<AnyField>, mapping: &Mapping) -> i64 {
    match (pc_after(field), mapping.after) {
        (Some(y), Some(x)) => i64::from(y) - i64::from(x),
        _ => 0,
    }
}

/// A code section to raise.
pub(crate) struct CodeSection<'a> {
    pub section: SectionId,
    pub bytes: &'a [u8],
    /// Sorted by offset; their fields don't overlap, and are in the bytes.
    pub relocations: &'a [Located],
    /// Offsets that start an instruction or data (symbols'), sorted and
    /// unique, none past the end.
    pub anchors: &'a [u32],
    pub first_label: u32,
    pub map: &'static RelocationMap,
    /// Spans known to be data (sorted, apart): decoded as data from the
    /// first pass.
    pub data: &'a [(u32, u32)],
    /// Offsets (sorted) that must be found again where the code moves,
    /// which needn't start an instruction (a field inside one): each gets
    /// the label of the instruction holding it, or its own in data
    /// ([`RaisedCode::marks`]).
    pub marks: &'a [u32],
}

/// A raised code section.
pub(crate) struct RaisedCode {
    pub code: AnyCode,
    /// Each anchor's label.
    pub anchors: Vec<Label>,
    /// Each mark's place: the label of the instruction holding it (or its
    /// own, in data), and how far past that label it is.
    pub marks: Vec<(Label, u32)>,
    /// The next label after those the code took.
    pub next_label: u32,
    pub choices: Vec<KindChoice>,
    /// The offsets of the instructions that compute an address outside
    /// the section from their own, with no relocation: in an image, each
    /// is a PC-relative operand nothing accounts for.
    pub outside: Vec<u32>,
}

/// How many times a section is decoded, each time with the data the last
/// found.
const PASSES: usize = 3;

/// Raises `section` as `isa`'s code: `None` if it doesn't lower back to
/// its own bytes and relocations.
pub(crate) fn raise(isa: &AnyIsa, section: &CodeSection<'_>) -> Option<RaisedCode> {
    turbonop_isa_code::any::visit(isa, Raise(section))
}

struct Raise<'a, 'b>(&'a CodeSection<'b>);

impl VisitCode for Raise<'_, '_> {
    type Output = Option<RaisedCode>;

    fn visit<I: AnyEncode>(self, isa: &I) -> Option<RaisedCode> {
        let s = self.0;
        let cx = isa.context(s.bytes, 0);
        let mut forced: Vec<(u32, u32)> = s.data.to_vec();
        let mut pass = 0;
        let attempt = loop {
            let attempt = attempt(isa, &cx, s, &forced)?;
            pass += 1;
            if attempt.data.is_empty() || pass == PASSES {
                break attempt;
            }
            forced.extend(attempt.data.iter().copied());
            forced.sort_unstable();
            forced = merge(forced);
        };
        // The check: lowered, the section is what it was.
        let lowered = lower(isa, &attempt.code, s.section, s.map, &attempt.choices).ok()?;
        if lowered.bytes != s.bytes
            || lowered.relocations.len() != s.relocations.len()
            || lowered
                .relocations
                .iter()
                .zip(s.relocations)
                .any(|(a, b)| (a.offset, a.symbol, a.kind) != (b.offset, b.symbol, b.kind))
        {
            return None;
        }
        Some(RaisedCode {
            code: I::any_code(attempt.code),
            anchors: attempt.anchors,
            marks: attempt.marks,
            next_label: attempt.next_label,
            choices: attempt.choices,
            outside: attempt.outside,
        })
    }
}

/// Spans, sorted, with those that touch or overlap joined.
fn merge(spans: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(spans.len());
    for (a, b) in spans {
        match out.last_mut() {
            Some(last) if a <= last.1 => last.1 = last.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

/// One raising of a code section.
struct Attempt<I: Encode> {
    code: Code<I>,
    anchors: Vec<Label>,
    marks: Vec<(Label, u32)>,
    next_label: u32,
    choices: Vec<KindChoice>,
    /// Spans of relocations of data types found in data that wasn't
    /// forced to be: to force on the next pass.
    data: Vec<(u32, u32)>,
    /// The instructions computing an address outside the section with no
    /// relocation, by offset.
    outside: Vec<u32>,
}

/// A piece of a section, as decoded.
struct Piece<E> {
    at: u32,
    len: u32,
    /// Its instruction, if it decoded.
    instruction: Option<E>,
}

/// The symbolizer: relocations' references, and labels.
struct Symbols<'a> {
    section: SectionId,
    size: u64,
    relocations: &'a [Located],
    /// Each instruction's offset and length, in order.
    instructions: &'a [(u32, u32)],
    /// The labels, by offset.
    labels: RefCell<BTreeMap<u32, Label>>,
    next: Cell<u32>,
    /// The start and end of the instruction being symbolized.
    start: Cell<u32>,
    end: Cell<u32>,
    /// The instructions that computed an address outside the section.
    outside: RefCell<Vec<u32>>,
}

impl Symbols<'_> {
    fn label_at(&self, offset: u32) -> Label {
        *self.labels.borrow_mut().entry(offset).or_insert_with(|| {
            let l = Label(self.next.get());
            self.next.set(l.0 + 1);
            l
        })
    }
}

impl Symbolizer for Symbols<'_> {
    fn number(&self, at: u64, _: i64) -> Option<Reference> {
        let at = u32::try_from(at).ok()?;
        let k = self
            .relocations
            .binary_search_by_key(&at, |r| r.offset)
            .ok()?;
        let r = &self.relocations[k];
        let m = r.mapping;
        let mut addend = r.addend;
        if let Some(x) = m.after {
            // (The PC is the instruction's end: so many bytes past the
            // field's.)
            let y = self.end.get().saturating_sub(r.end());
            addend = addend.wrapping_add(i64::from(y) - i64::from(x));
        }
        Some(Reference {
            referent: Referent::Symbol(r.symbol),
            addend,
            relation: m.relation,
            part: m.part,
            certainty: r.certainty,
        })
    }

    #[allow(clippy::cast_possible_wrap, clippy::cast_possible_truncation)] // An address's bits.
    fn address(&self, address: u64) -> Reference {
        if address > self.size {
            self.outside.borrow_mut().push(self.start.get());
            return Reference::address(Referent::Section(self.section), address as i64);
        }
        let offset = address as u32;
        match self.instructions.binary_search_by_key(&offset, |i| i.0) {
            Ok(_) => Reference::to(self.label_at(offset)),
            Err(k) if k > 0 && offset - self.instructions[k - 1].0 < self.instructions[k - 1].1 => {
                let start = self.instructions[k - 1].0;
                Reference {
                    addend: i64::from(offset - start),
                    ..Reference::to(self.label_at(start))
                }
            }
            Err(_) => Reference::to(self.label_at(offset)),
        }
    }
}

/// Resolves a section's own labels (at their offsets, the section at 0)
/// and its own address; nothing else.
struct Own<'a> {
    section: SectionId,
    first: u32,
    /// Each label's offset, by number from `first`.
    offsets: &'a [Option<u32>],
}

impl Resolver for Own<'_> {
    fn value(&self, r: &Reference) -> Option<i64> {
        if r.relation != Relation::Address {
            return None;
        }
        match r.referent {
            Referent::Section(s) if s == self.section => Some(r.addend),
            Referent::Label(l) => {
                let offset = (*self.offsets.get(l.0.checked_sub(self.first)? as usize)?)?;
                Some(i64::from(offset).wrapping_add(r.addend))
            }
            _ => None,
        }
    }
}

#[allow(clippy::too_many_lines)]
fn attempt<I: AnyEncode>(
    isa: &I,
    cx: &I::Context,
    s: &CodeSection<'_>,
    forced: &[(u32, u32)],
) -> Option<Attempt<I>> {
    let bytes = s.bytes;
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    // Where decoding starts again.
    let mut boundaries: Vec<u32> = s.anchors.to_vec();
    boundaries.extend(forced.iter().flat_map(|&(a, b)| [a, b]));
    boundaries.sort_unstable();
    boundaries.dedup();
    let mut pieces: Vec<Piece<I::EncodedInstruction>> = Vec::new();
    let (mut at, mut b, mut f) = (0u32, 0usize, 0usize);
    let step = u32::try_from(I::ALIGNMENT.max(1)).unwrap_or(1);
    while at < len {
        while f < forced.len() && forced[f].1 <= at {
            f += 1;
        }
        if f < forced.len() && forced[f].0 <= at {
            let end = forced[f].1.min(len);
            pieces.push(Piece {
                at,
                len: end - at,
                instruction: None,
            });
            at = end;
            continue;
        }
        while b < boundaries.len() && boundaries[b] <= at {
            b += 1;
        }
        let end = boundaries.get(b).copied().unwrap_or(len).min(len);
        let decoded = isa
            .decode(cx, &bytes[at as usize..end as usize], u64::from(at))
            .ok()
            .and_then(|i| {
                let n = u32::try_from(I::len(&i)).ok()?;
                (n > 0 && n <= end - at).then_some((i, n))
            });
        match decoded {
            Some((i, n)) => {
                pieces.push(Piece {
                    at,
                    len: n,
                    instruction: Some(i),
                });
                at += n;
            }
            None => {
                let n = step.min(end - at);
                pieces.push(Piece {
                    at,
                    len: n,
                    instruction: None,
                });
                at += n;
            }
        }
    }
    let instructions: Vec<(u32, u32)> = pieces
        .iter()
        .filter(|p| p.instruction.is_some())
        .map(|p| (p.at, p.len))
        .collect();
    let symbols = Symbols {
        section: s.section,
        size: u64::from(len),
        relocations: s.relocations,
        instructions: &instructions,
        labels: RefCell::new(BTreeMap::new()),
        next: Cell::new(s.first_label),
        start: Cell::new(0),
        end: Cell::new(0),
        outside: RefCell::new(Vec::new()),
    };
    // The anchors' labels first.
    let anchors: Vec<Label> = s.anchors.iter().map(|&a| symbols.label_at(a)).collect();
    // Each instruction as a machine instruction.
    let mut machines: Vec<Option<I::MachineInstruction>> = Vec::with_capacity(pieces.len());
    for p in &pieces {
        machines.push(p.instruction.as_ref().map(|i| {
            symbols.start.set(p.at);
            symbols.end.set(p.at + p.len);
            isa.machine_instruction(cx, i, u64::from(p.at), &symbols)
        }));
    }
    // The marks': the label of the instruction holding each.
    let marks: Vec<(Label, u32)> = s
        .marks
        .iter()
        .map(|&m| {
            let k = instructions.partition_point(|i| i.0 <= m);
            match k.checked_sub(1).map(|k| instructions[k]) {
                Some((at, n)) if m < at + n => (symbols.label_at(at), m - at),
                _ => (symbols.label_at(m), 0),
            }
        })
        .collect();
    let outside = symbols.outside.into_inner();
    let labels = symbols.labels.into_inner();
    let next = symbols.next.get();
    // Each label's offset, for encoding.
    let first = s.first_label;
    let mut offsets = vec![None; (next - first) as usize];
    for (&offset, l) in &labels {
        offsets[(l.0 - first) as usize] = Some(offset);
    }
    let own = Own {
        section: s.section,
        first,
        offsets: &offsets,
    };
    // Each instruction checked: the relocation types it chose, by field
    // offset, if it encodes back.
    let mut checking = Checking {
        scratch: vec![0u8; I::MAX_LENGTH.max(64)],
        fixups: Vec::new(),
        used: vec![false; s.relocations.len()],
    };
    let mut kept: Vec<Option<Vec<(u32, u16)>>> = Vec::with_capacity(pieces.len());
    for (p, m) in pieces.iter().zip(&machines) {
        kept.push(
            m.as_ref()
                .and_then(|m| check(isa, cx, m, p, s, &own, &mut checking)),
        );
    }
    // The items, and the data the instructions that didn't encode back
    // leave.
    let mut b: Builder<'_, '_, I> = Builder {
        s,
        forced,
        code: Code::new(0),
        labels,
        next,
        choices: Vec::new(),
        data: Vec::new(),
        relocation: 0,
    };
    let mut run: Option<(u32, u32)> = None;
    for ((p, m), k) in pieces.iter().zip(machines).zip(kept) {
        match (m, k) {
            (Some(m), Some(kinds)) => {
                if let Some(r) = run.take() {
                    b.data(r)?;
                }
                let label = if kinds.is_empty() {
                    b.labels.get(&p.at).copied()
                } else {
                    Some(b.label_at(p.at))
                };
                if let Some(l) = label {
                    b.bind(l);
                }
                for (offset, kind) in kinds {
                    b.choices.push(KindChoice {
                        label,
                        offset,
                        kind,
                    });
                }
                b.code.push(m);
                b.code.lengths.push(p.len);
                // (Its relocations are its own.)
                let end = p.at + p.len;
                while b.relocation < s.relocations.len() && s.relocations[b.relocation].offset < end
                {
                    b.relocation += 1;
                }
            }
            _ => {
                run = Some(match run {
                    Some((a, _)) => (a, p.at + p.len),
                    None => (p.at, p.at + p.len),
                });
            }
        }
    }
    if let Some(r) = run.take() {
        b.data(r)?;
    }
    // Labels at the end.
    let end: Vec<Label> = b.labels.range(len..).map(|(_, &l)| l).collect();
    for l in end {
        b.bind(l);
    }
    let mut code = Code::new(b.next);
    code.items = b.code.items;
    code.lengths = b.code.lengths;
    Some(Attempt {
        code,
        anchors,
        marks,
        next_label: b.next,
        choices: b.choices,
        data: b.data,
        outside,
    })
}

/// Builds a code section's items.
struct Builder<'a, 'b, I: Encode> {
    s: &'a CodeSection<'b>,
    forced: &'a [(u32, u32)],
    code: Code<I>,
    /// The labels, by offset.
    labels: BTreeMap<u32, Label>,
    next: u32,
    choices: Vec<KindChoice>,
    /// Spans of relocations of data types in data not forced to be.
    data: Vec<(u32, u32)>,
    /// The first relocation not yet placed.
    relocation: usize,
}

impl<I: AnyEncode> Builder<'_, '_, I> {
    /// Binds `label` here.
    fn bind(&mut self, label: Label) {
        self.code.bind(label);
        self.code.lengths.push(0);
    }

    /// The label at `offset`, made if there's none.
    fn label_at(&mut self, offset: u32) -> Label {
        let next = &mut self.next;
        *self.labels.entry(offset).or_insert_with(|| {
            let l = Label(*next);
            *next += 1;
            l
        })
    }

    /// Bytes `start..end` as data: the labels in them bound, the
    /// relocations in them references.
    fn data(&mut self, (start, end): (u32, u32)) -> Option<()> {
        let s = self.s;
        if let Some(&l) = self.labels.get(&start) {
            self.bind(l);
        }
        let mut data: Data<I::Field> = Data {
            bytes: s.bytes[start as usize..end as usize].to_vec(),
            references: Vec::new(),
            labels: self
                .labels
                .range(start + 1..end)
                .map(|(&o, &l)| (l, o - start))
                .collect(),
        };
        let mut label = None;
        while self.relocation < s.relocations.len() && s.relocations[self.relocation].offset < end {
            let r = &s.relocations[self.relocation];
            self.relocation += 1;
            if r.offset < start {
                continue;
            }
            let m = r.mapping;
            let field = m.data_field();
            let o = r.offset - start;
            m.addend.write(&mut data.bytes[o as usize..], 0);
            if s.map.kind(field, m.relation, m.part).map(|d| d.kind) != Some(r.kind) {
                let l = match label {
                    Some(l) => l,
                    None => {
                        let bound = self.labels.contains_key(&start);
                        let l = self.label_at(start);
                        if !bound {
                            self.bind(l);
                        }
                        label = Some(l);
                        l
                    }
                };
                self.choices.push(KindChoice {
                    label: Some(l),
                    offset: o,
                    kind: r.kind,
                });
            }
            data.references.push(DataReference {
                offset: o,
                field: field_of::<I>(field)?,
                reference: Reference {
                    referent: Referent::Symbol(r.symbol),
                    addend: r.addend.wrapping_add(bias(field, m)),
                    relation: m.relation,
                    part: m.part,
                    certainty: r.certainty,
                },
            });
            if !matches!(field, DataField::Instruction(_))
                && !self
                    .forced
                    .iter()
                    .any(|&(a, b)| a <= r.offset && r.end() <= b)
            {
                self.data.push((r.offset, r.end()));
            }
        }
        self.code.lengths.push(end - start);
        if data.references.is_empty() && data.labels.is_empty() {
            self.code.items.push(Item::Bytes(data.bytes));
        } else {
            self.code.items.push(Item::Data(data));
        }
        Some(())
    }
}

/// `field`, of `I`'s fields.
fn field_of<I: AnyEncode>(field: DataField<AnyField>) -> Option<DataField<I::Field>> {
    Some(match field {
        DataField::Width(w) => DataField::Width(w),
        DataField::Relative(w) => DataField::Relative(w),
        DataField::Instruction(f) => DataField::Instruction(I::field(f)?),
    })
}

/// What checking instructions reuses.
struct Checking<F> {
    scratch: Vec<u8>,
    fixups: Vec<Fixup<F>>,
    /// The relocations instructions account for.
    used: Vec<bool>,
}

/// Whether machine instruction `m`, of piece `p`, encodes back to its
/// bytes at its place, accounting for every relocation it overlaps: the
/// types it chose that the map wouldn't have, by field offset, if so.
fn check<I: AnyEncode>(
    isa: &I,
    cx: &I::Context,
    m: &I::MachineInstruction,
    p: &Piece<I::EncodedInstruction>,
    s: &CodeSection<'_>,
    own: &Own<'_>,
    c: &mut Checking<I::Field>,
) -> Option<Vec<(u32, u16)>> {
    let place = u64::from(p.at);
    let len = p.len as usize;
    c.fixups.clear();
    let encoded = loop {
        let fixups = &mut c.fixups;
        match isa.encode(cx, m, place, own, &mut c.scratch, |f| fixups.push(f)) {
            Ok(e) => break e,
            Err(turbonop_isa::EncodeError::Truncated { needed })
                if needed as usize > c.scratch.len() && (needed as usize) < 1 << 16 =>
            {
                c.scratch.resize(needed as usize, 0);
                c.fixups.clear();
            }
            Err(_) => return None,
        }
    };
    if I::len(&encoded) != len {
        return None;
    }
    let out = &mut c.scratch[..len];
    let mut kinds = Vec::new();
    let mut matched: [usize; 4] = [usize::MAX; 4];
    for (j, f) in c.fixups.iter().enumerate() {
        let Referent::Symbol(symbol) = f.reference.referent else {
            return None;
        };
        let at = p.at.checked_add(f.offset)?;
        let k = s.relocations.binary_search_by_key(&at, |r| r.offset).ok()?;
        let r = &s.relocations[k];
        if r.symbol != symbol || c.used[k] || j >= matched.len() || matched.contains(&k) {
            return None;
        }
        matched[j] = k;
        let field = DataField::Instruction(I::any_field(f.field));
        let mapping = r.mapping;
        let relation = f.reference.relation;
        let part = f.reference.part;
        if s.map.kind(field, relation, part).map(|d| d.kind) != Some(r.kind) {
            if mapping.relation != relation || mapping.part != part {
                return None;
            }
            kinds.push((f.offset, r.kind));
        }
        let raw = f.reference.addend.wrapping_sub(bias(field, mapping));
        if !mapping.addend.write(out.get_mut(f.offset as usize..)?, raw) {
            return None;
        }
    }
    // Every relocation it overlaps is one of its fields'.
    let first = s.relocations.partition_point(|r| r.end() <= p.at);
    let end = p.at + p.len;
    let overlapping = s.relocations[first..]
        .iter()
        .take_while(|r| r.offset < end)
        .count();
    let count = matched.iter().filter(|&&k| k != usize::MAX).count();
    if overlapping != count
        || matched
            .iter()
            .any(|&k| k != usize::MAX && (k < first || k >= first + overlapping))
        || *out != s.bytes[p.at as usize..end as usize]
    {
        return None;
    }
    for &k in matched.iter().filter(|&&k| k != usize::MAX) {
        c.used[k] = true;
    }
    Some(kinds)
}

/// A relocation, lowered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Lowered {
    pub offset: u32,
    pub symbol: SymbolId,
    pub kind: u16,
}

/// `code`, `isa`'s, of `section`, assembled at 0: references to its own
/// labels and to the section resolved, every other one a fixup.
pub(crate) fn assemble<I: AnyEncode>(
    isa: &I,
    code: &Code<I>,
    section: SectionId,
) -> Result<turbonop_isa_code::Section<I::Field>, turbonop_isa_code::AssembleError> {
    let own = Own {
        section,
        first: 0,
        offsets: &[],
    };
    turbonop_isa_code::assemble_in_own_context(isa, Default::default(), code, 0, &own)
}

/// A section, lowered: its bytes, its labels' offsets, and its
/// relocations, sorted by offset.
pub(crate) struct LoweredSection {
    pub bytes: Vec<u8>,
    pub labels: Vec<(Label, u64)>,
    pub relocations: Vec<Lowered>,
}

/// `code`, `isa`'s, lowered: assembled at 0, every reference to a symbol
/// a relocation, its type through `map` backwards (or `choices`), its
/// addend written in.
pub(crate) fn lower<I: AnyEncode>(
    isa: &I,
    code: &Code<I>,
    section: SectionId,
    map: &RelocationMap,
    choices: &[KindChoice],
) -> Result<LoweredSection, LowerError> {
    let assembled =
        assemble(isa, code, section).map_err(|error| LowerError::Assemble { section, error })?;
    let chosen = chosen(choices, &assembled.labels);
    let mut bytes = assembled.bytes;
    let mut relocations =
        Vec::with_capacity(assembled.relocations.len() + assembled.data_relocations.len());
    for r in &assembled.relocations {
        let at = r.offset + u64::from(r.fixup.offset);
        let field = DataField::Instruction(I::any_field(r.fixup.field));
        relocations.push(lower_one(
            &mut bytes,
            at,
            field,
            &r.fixup.reference,
            map,
            &chosen,
            section,
        )?);
    }
    for r in &assembled.data_relocations {
        let field = r.field.map(I::any_field);
        relocations.push(lower_one(
            &mut bytes,
            r.offset,
            field,
            &r.reference,
            map,
            &chosen,
            section,
        )?);
    }
    relocations.sort_by_key(|r| r.offset);
    Ok(LoweredSection {
        bytes,
        labels: assembled.labels,
        relocations,
    })
}

/// `data`, lowered: its references relocations, their types through `map`
/// backwards (or `choices`), their addends written in.
pub(crate) fn lower_data(
    data: &Data<AnyField>,
    section: SectionId,
    map: Option<&RelocationMap>,
    choices: &[KindChoice],
) -> Result<LoweredSection, LowerError> {
    let mut bytes = data.bytes.clone();
    let mut relocations = Vec::with_capacity(data.references.len());
    let labels: Vec<(Label, u64)> = data
        .labels
        .iter()
        .map(|&(l, o)| (l, u64::from(o)))
        .collect();
    if !data.references.is_empty() {
        let map = map.ok_or(LowerError::NoMap)?;
        let chosen = chosen(choices, &labels);
        for r in &data.references {
            relocations.push(lower_one(
                &mut bytes,
                u64::from(r.offset),
                r.field,
                &r.reference,
                map,
                &chosen,
                section,
            )?);
        }
        relocations.sort_by_key(|r| r.offset);
    }
    Ok(LoweredSection {
        bytes,
        labels,
        relocations,
    })
}

/// The choices' offsets in the section, sorted, their labels at the
/// offsets `labels` give.
fn chosen(choices: &[KindChoice], labels: &[(Label, u64)]) -> Vec<(u64, u16)> {
    if choices.is_empty() {
        return Vec::new();
    }
    let mut by_label = labels.to_vec();
    by_label.sort_unstable_by_key(|l| l.0);
    let mut out: Vec<(u64, u16)> = choices
        .iter()
        .filter_map(|c| {
            let base = match c.label {
                Some(l) => {
                    let k = by_label.binary_search_by_key(&l, |x| x.0).ok()?;
                    by_label[k].1
                }
                None => 0,
            };
            Some((base + u64::from(c.offset), c.kind))
        })
        .collect();
    out.sort_unstable();
    out
}

/// A reference at `at`, in `field`, lowered to a relocation, its addend
/// written into `bytes`.
fn lower_one(
    bytes: &mut [u8],
    at: u64,
    field: DataField<AnyField>,
    reference: &Reference,
    map: &RelocationMap,
    chosen: &[(u64, u16)],
    section: SectionId,
) -> Result<Lowered, LowerError> {
    let Referent::Symbol(symbol) = reference.referent else {
        return Err(LowerError::Referent {
            section,
            offset: at,
        });
    };
    let mapping = match chosen.binary_search_by_key(&at, |c| c.0) {
        Ok(k) => map.mapping(chosen[k].1),
        Err(_) => map.kind(field, reference.relation, reference.part),
    }
    .ok_or(LowerError::NoType {
        section,
        offset: at,
        field,
        relation: reference.relation,
        part: reference.part,
    })?;
    let raw = reference.addend.wrapping_sub(bias(field, mapping));
    let offset = u32::try_from(at).map_err(|_| LowerError::TooLarge { section })?;
    let fits = bytes
        .get_mut(offset as usize..)
        .is_some_and(|b| mapping.addend.write(b, raw));
    if !fits {
        return Err(LowerError::Addend {
            section,
            offset: at,
            kind: mapping.kind,
        });
    }
    Ok(Lowered {
        offset,
        symbol,
        kind: mapping.kind,
    })
}
