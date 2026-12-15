//! A module raised to functions of blocks.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use turbonop_coff::{Machine, symbol_type};
use turbonop_isa::{
    ControlFlow, Delay, FlowKind, Label, Reference, Referent, Relation, SectionId, SymbolId,
    Symbolizer, Target,
};
use turbonop_isa_code::any::{AnyEncode, VisitCode};
use turbonop_isa_code::{AnyCode, Code, Item};

use super::lower::rereference;
use super::metadata;
use super::{
    Block, CodeLayout, DebugRecords, DisplacedReference, Function, FunctionError, FunctionModule,
    Piece, Pin, PinnedRegion, ReferenceLocation, Terminator,
};
use crate::module::{
    Binding, Contents, Definition, Module, SectionFormat, SectionKind, SymbolFormat,
};

/// What an item of a code section is, as assembled.
#[derive(Clone, Copy, Debug)]
enum ItemKind {
    /// A label.
    Label(Label),
    /// An instruction, and how control leaves it.
    Instruction(ControlFlow),
    /// Bytes with no references (data, or code that didn't decode): an
    /// indirect jump in a function that holds some may read its targets
    /// there.
    Bytes,
    /// Data with references, or padding.
    Data,
}

/// A code section, assembled and decoded where it assembled.
struct Analysis {
    /// Each item's offset.
    offsets: Vec<u32>,
    /// Each item's length.
    lengths: Vec<u32>,
    kinds: Vec<ItemKind>,
    /// The labels bound in it, and their offsets.
    labels: Vec<(Label, u32)>,
    /// Each instruction's references that aren't to its own labels: the
    /// item, the field's offset in it, and the reference.
    fixups: Vec<(usize, u32, Reference)>,
    /// Data items' references: the item, its index, the reference, and
    /// whether its field is a distance from itself
    /// ([`DataField::Relative`](turbonop_isa_code::DataField::Relative)).
    data: Vec<(usize, usize, Reference, bool)>,
    /// Its size.
    size: u32,
    /// Whether an instruction set can add jumps to it.
    jumps: bool,
    /// Whether an instruction computes, from its own place, an address
    /// past the section or inside an instruction (bytes in code that
    /// decode as one, mostly): its distance must stay as it is.
    odd: bool,
    /// Each instruction that computes, from its own place, an address in
    /// bytes with no references (a table of distances): the instruction's
    /// item and the bytes'.
    reads_bytes: Vec<(usize, usize)>,
}

impl Analysis {
    /// The item holding byte `offset` (not a label).
    fn item_at(&self, offset: u32) -> Option<usize> {
        let k = self.offsets.partition_point(|&o| o <= offset);
        // (Items are contiguous: it is the last with bytes starting at or
        // before it.)
        let j = (0..k).rev().find(|&j| self.lengths[j] > 0)?;
        (self.offsets[j] + self.lengths[j] > offset).then_some(j)
    }

    /// Item `k`'s fixups.
    fn fixups_of(&self, k: usize) -> &[(usize, u32, Reference)] {
        // (In the order of their items.)
        let from = self.fixups.partition_point(|f| f.0 < k);
        let to = self.fixups.partition_point(|f| f.0 <= k);
        &self.fixups[from..to]
    }

    /// The first instruction starting at `offset`.
    fn instruction_at(&self, offset: u32) -> Option<usize> {
        let k = self.offsets.partition_point(|&o| o < offset);
        (k..self.offsets.len())
            .take_while(|&j| self.offsets[j] == offset)
            .find(|&j| matches!(self.kinds[j], ItemKind::Instruction(_)))
    }
}

/// Assembles a code section and decodes each instruction where it went.
struct Analyze<'a> {
    code: &'a AnyCode,
    section: SectionId,
}

impl VisitCode for Analyze<'_> {
    type Output = Option<Analysis>;

    fn visit<I: AnyEncode>(self, isa: &I) -> Option<Analysis> {
        let code = I::code(self.code)?;
        let assembled = crate::code::assemble(isa, code, self.section).ok()?;
        let bytes = &assembled.bytes;
        let size = u32::try_from(bytes.len()).ok()?;
        let cx = isa.context(bytes, 0);
        let n = code.items.len();
        let mut out = Analysis {
            offsets: Vec::with_capacity(n),
            lengths: Vec::with_capacity(n),
            kinds: Vec::with_capacity(n),
            labels: Vec::with_capacity(assembled.labels.len()),
            fixups: Vec::new(),
            data: Vec::new(),
            size,
            jumps: isa.jump(Reference::to(Label(0))).is_some(),
            odd: false,
            reads_bytes: Vec::new(),
        };
        // The addresses instructions compute from their own places.
        let addresses = Addresses {
            relocations: &assembled.relocations,
            found: core::cell::RefCell::new(Vec::new()),
        };
        for (k, item) in code.items.iter().enumerate() {
            let at = u32::try_from(*assembled.items.get(k)?).ok()?;
            let next = match assembled.items.get(k + 1) {
                Some(&o) => u32::try_from(o).ok()?,
                None => size,
            };
            let len = next.checked_sub(at)?;
            let kind = match item {
                Item::Label(l) => ItemKind::Label(*l),
                Item::Instruction(_) => {
                    let i = isa
                        .decode(&cx, bytes.get(at as usize..)?, u64::from(at))
                        .ok()?;
                    // (Decoded where it assembled, it is its own length:
                    // not padded.)
                    if I::len(&i) != len as usize {
                        return None;
                    }
                    let before = addresses.found.borrow().len();
                    let _ = isa.machine_instruction(&cx, &i, u64::from(at), &addresses);
                    for t in addresses.found.borrow_mut().iter_mut().skip(before) {
                        t.1 = k;
                    }
                    ItemKind::Instruction(isa.flow(&cx, &i, u64::from(at)))
                }
                Item::Bytes(_) => ItemKind::Bytes,
                Item::Data(d) => {
                    for (j, r) in d.references.iter().enumerate() {
                        out.data.push((
                            k,
                            j,
                            r.reference,
                            matches!(r.field, turbonop_isa_code::DataField::Relative(_)),
                        ));
                    }
                    // (Data with no references is bytes: a table of
                    // distances, say, that only the code reading it knows.)
                    if d.references.is_empty() {
                        ItemKind::Bytes
                    } else {
                        ItemKind::Data
                    }
                }
                Item::Align(_) => ItemKind::Data,
            };
            out.offsets.push(at);
            out.lengths.push(len);
            out.kinds.push(kind);
        }
        for &(l, o) in &assembled.labels {
            out.labels.push((l, u32::try_from(o).ok()?));
        }
        let found = addresses.found.into_inner();
        for &(t, k) in &found {
            if let Some(j) = u32::try_from(t).ok().and_then(|t| out.item_at(t))
                && matches!(out.kinds[j], ItemKind::Bytes)
            {
                out.reads_bytes.push((k, j));
            }
        }
        out.odd = found.into_iter().any(|(t, _)| {
            t > u64::from(size)
                || u32::try_from(t)
                    .ok()
                    .and_then(|t| out.item_at(t))
                    .is_some_and(|k| {
                        matches!(out.kinds[k], ItemKind::Instruction(_))
                            && u64::from(out.offsets[k]) != t
                    })
        });
        for r in &assembled.relocations {
            let offset = u32::try_from(r.offset).ok()?;
            let item = out.instruction_at(offset)?;
            out.fixups.push((item, r.fixup.offset, r.fixup.reference));
        }
        Some(out)
    }
}

/// Records the addresses instructions compute from their own places
/// (fields a relocation covers aren't addresses).
struct Addresses<'a, F> {
    relocations: &'a [turbonop_isa_code::Relocation<F>],
    /// Each address, and its instruction's item (`usize::MAX` until
    /// known).
    found: core::cell::RefCell<Vec<(u64, usize)>>,
}

impl<F> Symbolizer for Addresses<'_, F> {
    fn number(&self, at: u64, _: i64) -> Option<Reference> {
        // (Sorted by instruction: the field's is a few bytes past.)
        let k = self.relocations.partition_point(|r| r.offset <= at);
        self.relocations[..k]
            .iter()
            .rev()
            .take_while(|r| at - r.offset < 32)
            .find(|r| r.offset + u64::from(r.fixup.offset) == at)
            .map(|r| r.fixup.reference)
    }

    #[allow(clippy::cast_possible_wrap)] // (An address's bits.)
    fn address(&self, address: u64) -> Reference {
        self.found.borrow_mut().push((address, usize::MAX));
        Reference::address(Referent::Image, address as i64)
    }
}

/// A `.pdata` entry, read.
pub(super) struct PdataEntry {
    /// The code section and the function's range in it.
    pub section: SectionId,
    pub begin: u32,
    pub end: u32,
    /// The entry.
    pub entry: super::DataRange,
    /// Where its unwind information is, if not packed into the entry.
    pub information: Option<(SectionId, u32)>,
}

/// Where things are: each label's and each symbol's section and offset.
pub(super) struct Positions {
    pub symbols: Vec<Option<(SectionId, u32)>>,
    /// Each section's size.
    pub sizes: Vec<u32>,
}

impl Positions {
    /// Where `symbol` plus `addend` is: in a section, at most at its end.
    pub fn resolve(&self, symbol: SymbolId, addend: i64) -> Option<(SectionId, u32)> {
        let (section, offset) = (*self.symbols.get(symbol.0 as usize)?)?;
        let at = i64::from(offset).checked_add(addend)?;
        let at = u32::try_from(at).ok()?;
        (at <= *self.sizes.get(section.0 as usize)?).then_some((section, at))
    }

    /// Where `reference` refers to, if to a symbol in a section.
    pub fn of(&self, reference: &Reference) -> Option<(SectionId, u32)> {
        match reference.referent {
            Referent::Symbol(s) if reference.relation != Relation::SectionIndex => {
                self.resolve(s, reference.addend)
            }
            _ => None,
        }
    }
}

/// A reference found to a symbol.
struct Found {
    location: ReferenceLocation,
    symbol: SymbolId,
    addend: i64,
    /// Where it lands.
    target: (SectionId, u32),
    /// The kind of section it is in.
    from: SectionKind,
    /// Whether its field is a distance from itself, with an addend: a
    /// jump table's entry relative to the table, whose target isn't the
    /// symbol plus the addend.
    distance: bool,
}

/// A function's start, as symbols and `.pdata` say.
#[derive(Default)]
struct Start {
    /// Its `.pdata` entry, by index.
    pdata: Option<usize>,
}

/// How a code section's items become pieces and blocks: what to insert.
struct Plan {
    pieces: Vec<PlannedPiece>,
    /// Labels to bind before old items, by old index.
    inserts: BTreeMap<usize, Vec<Label>>,
    /// A label to bind at the section's end.
    end: Option<Label>,
}

/// A function's blocks, planned: each one's new label (if it has none
/// bound) and its range of old items.
type PlannedBlocks = Vec<(Option<Label>, Range<usize>)>;

enum PlannedPiece {
    Items(Range<usize>),
    /// A function (by index): its blocks' new labels (if any) and old
    /// ranges, and its end label.
    Function {
        function: usize,
        blocks: PlannedBlocks,
        end: Label,
    },
}

/// What a plan made of a section's code.
struct Rebuilt {
    code: AnyCode,
    /// Each old item's new index.
    new_index: Vec<usize>,
    pieces: Vec<Piece>,
    /// Each function's new range and its blocks' new ranges.
    functions: Vec<(usize, Range<usize>, Vec<Range<usize>>)>,
}

/// `module`'s code as functions of blocks.
///
/// Functions are found from function symbols, COMDAT leaders, and
/// `.pdata`; each function's blocks from its control flow; its metadata
/// as ranges over the module's data. A module with no instruction set (or
/// no code) has none.
///
/// # Errors
///
/// [`FunctionError`]: a code section doesn't lay out as it assembles; a
/// `.pdata` entry names no function; a function starts inside another's
/// `.pdata` range, or starts or ends inside an instruction; or an
/// instruction's displaced reference can't be rewritten.
#[allow(clippy::too_many_lines)]
pub fn raise(mut module: Module<'_>) -> Result<FunctionModule<'_>, FunctionError> {
    let Some(isa) = module.isa.clone() else {
        return Ok(FunctionModule {
            module,
            sections: Vec::new(),
            functions: Vec::new(),
            displaced: Vec::new(),
        });
    };
    let n = module.sections.len();
    let section_id = |i: usize| SectionId(u32::try_from(i).unwrap_or(u32::MAX));

    // Each code section, assembled and decoded, in parallel (the first
    // that doesn't lay out, by section order, the error).
    let indexes: Vec<usize> = (0..n).collect();
    let analyses: Vec<Option<Analysis>> =
        turbonop_par::map_balanced(&indexes, 16, |&i| match &module.sections[i].contents {
            Contents::Code(code) => Some(
                turbonop_isa_code::any::visit(
                    &isa,
                    Analyze {
                        code,
                        section: section_id(i),
                    },
                )
                .ok_or(FunctionError::Layout {
                    section: section_id(i),
                }),
            ),
            _ => None,
        })
        .into_iter()
        .map(Option::transpose)
        .collect::<Result<_, _>>()?;

    // Where every label and symbol is.
    let positions = positions(&module, &analyses);

    // `.pdata`.
    let machine = module.machine();
    let code: Vec<bool> = analyses.iter().map(Option::is_some).collect();
    let pdata = metadata::pdata(&module, &positions, &code, machine)?;

    // Each code section's function starts: function symbols, COMDAT
    // leaders, `.pdata` begins.
    let mut starts: Vec<BTreeMap<u32, Start>> = (0..n).map(|_| BTreeMap::new()).collect();
    let leaders: BTreeSet<u32> = module
        .groups
        .iter()
        .filter_map(|g| g.symbol)
        .map(|s| s.0)
        .collect();
    for (k, symbol) in module.symbols.iter().enumerate() {
        let function = match &symbol.format {
            SymbolFormat::Coff(f) => {
                f.record.kind & symbol_type::COMPLEX_MASK == symbol_type::FUNCTION
            }
            // (An image's: the PDB's procedures, and its publics marked as
            // functions, as an object's function symbols are.)
            SymbolFormat::Pe(f) => is_image_function(f.kind),
            SymbolFormat::New => false,
        };
        let leader = leaders.contains(&u32::try_from(k).unwrap_or(u32::MAX));
        if !(function || leader) {
            continue;
        }
        if let Some(Some((section, offset))) = positions.symbols.get(k)
            && analyses[section.0 as usize].is_some()
            && *offset < positions.sizes[section.0 as usize]
        {
            starts[section.0 as usize].entry(*offset).or_default();
        }
    }
    for (k, p) in pdata.iter().enumerate() {
        let start = starts[p.section.0 as usize].entry(p.begin).or_default();
        if start.pdata.is_some() {
            return Err(FunctionError::Pdata {
                section: p.entry.section,
                offset: p.entry.start,
            });
        }
        start.pdata = Some(k);
    }
    // (A function symbol inside a `.pdata` range is another entry to that
    // function, as MSVC's ARM64EC catch funclets have: a block, not a
    // function.)
    for p in &pdata {
        let inside: Vec<u32> = starts[p.section.0 as usize]
            .range(p.begin + 1..p.end)
            .filter(|(_, s)| s.pdata.is_none())
            .map(|(&o, _)| o)
            .collect();
        for o in inside {
            starts[p.section.0 as usize].remove(&o);
        }
    }

    // Symbols by section and offset.
    let mut symbols_at: BTreeMap<(u32, u32), Vec<SymbolId>> = BTreeMap::new();
    for (k, p) in positions.symbols.iter().enumerate() {
        if let Some((s, o)) = p
            && analyses[s.0 as usize].is_some()
        {
            symbols_at
                .entry((s.0, *o))
                .or_default()
                .push(SymbolId(u32::try_from(k).unwrap_or(u32::MAX)));
        }
    }

    // Every reference to a symbol that lands in code.
    let mut found = references(&module, &analyses, &positions);
    found.sort_by_key(|f| f.target.0.0);
    let referenced: BTreeSet<SymbolId> = found.iter().map(|f| f.symbol).collect();
    let distances = distances(&module, &positions, n);

    // Each section's functions' extents, and blocks.
    let mut functions: Vec<Function> = Vec::new();
    // Each function's section and start.
    let mut entries: Vec<(SectionId, u32)> = Vec::new();
    let mut displaced: Vec<DisplacedReference> = Vec::new();
    let mut layouts: Vec<CodeLayout> = Vec::new();
    let mut plans: Vec<(usize, Plan)> = Vec::new();
    for (i, a) in analyses.iter().enumerate() {
        let Some(a) = a else { continue };
        let section = section_id(i);
        let starts = &starts[i];
        if starts.is_empty() {
            continue;
        }
        // Extents.
        let mut extents: Vec<(u32, u32, Option<usize>)> = Vec::with_capacity(starts.len());
        let offsets: Vec<u32> = starts.keys().copied().collect();
        for (k, (&start, s)) in starts.iter().enumerate() {
            let next = offsets.get(k + 1).copied().unwrap_or(a.size);
            let end = match s.pdata {
                Some(p) => {
                    let end = pdata[p].end;
                    if end > next {
                        return Err(FunctionError::Overlap {
                            section,
                            offset: next,
                        });
                    }
                    end
                }
                None => next,
            };
            extents.push((start, end, s.pdata));
        }
        // Branch targets in the section, and what refers into it.
        let mut targets: BTreeSet<u32> = BTreeSet::new();
        let mut direct: Vec<Option<Option<u32>>> = vec![None; a.kinds.len()];
        for (k, kind) in a.kinds.iter().enumerate() {
            let ItemKind::Instruction(flow) = kind else {
                continue;
            };
            if flow.kind != FlowKind::Jump && flow.kind != FlowKind::Call {
                continue;
            }
            let Target::Direct(t) = flow.target else {
                continue;
            };
            // (A relocated target is its reference's; a resolved one, as
            // decoded.)
            let fixup = a.fixups_of(k).first().map(|f| f.2);
            let target = match fixup {
                Some(r) => positions
                    .of(&r)
                    .filter(|&(s, _)| s == section)
                    .map(|(_, o)| o),
                None => u32::try_from(t).ok().filter(|&t| t < a.size),
            };
            direct[k] = Some(target);
            if flow.kind == FlowKind::Jump
                && let Some(t) = target
            {
                targets.insert(t);
            }
        }
        let mut referred: BTreeSet<u32> = BTreeSet::new();
        let mut tables: BTreeSet<u32> = BTreeSet::new();
        // (Data that holds a distance to code no label describes: the
        // section's layout stays as it is.)
        // (An instruction reading another function's bytes: a table of
        // distances to its own code, most likely, that moving either
        // would break.)
        let function_of = |offset: u32| extents.partition_point(|e| e.0 <= offset);
        let frozen = distances[i]
            || a.odd
            || a.reads_bytes
                .iter()
                .any(|&(k, j)| function_of(a.offsets[k]) != function_of(a.offsets[j]));
        let found_here = &found[found.partition_point(|f| f.target.0.0 < section.0)
            ..found.partition_point(|f| f.target.0.0 <= section.0)];
        for f in found_here.iter().filter(|f| !f.distance) {
            referred.insert(f.target.1);
            // (A jump table's: data, in the same object. An image's raise
            // sees other objects' data too, which a raise from the object
            // doesn't: what it finds there is no table of the function's.)
            if !matches!(f.from, SectionKind::Unwind | SectionKind::Debug)
                && same_object(&module, location_section(&f.location), section)
            {
                tables.insert(f.target.1);
            }
        }
        // (A local symbol nothing refers to, such as a compiler's `$LN`
        // marks in a literal pool, needn't start a block: its label moves
        // with the block it is in. An image's raise doesn't see it.)
        for (&(_, o), ids) in symbols_at.range((section.0, 0)..=(section.0, u32::MAX)) {
            if ids.iter().any(|&id| {
                referenced.contains(&id)
                    || module
                        .symbol(id)
                        .is_none_or(|s| s.binding != Binding::Local)
            }) {
                referred.insert(o);
            }
        }
        // Each label bound just before an item.
        let mut label_before: Vec<Option<Label>> = vec![None; a.kinds.len() + 1];
        let mut run: Option<Label> = None;
        for (k, kind) in a.kinds.iter().enumerate() {
            match kind {
                ItemKind::Label(l) => {
                    if run.is_none() {
                        run = Some(*l);
                    }
                }
                _ => label_before[k] = run.take(),
            }
        }
        label_before[a.kinds.len()] = run;

        let mut plan = Plan {
            pieces: Vec::new(),
            inserts: BTreeMap::new(),
            end: None,
        };
        let mut layout_extents: Vec<(Range<usize>, usize)> = Vec::new();
        let mut at = 0usize;
        for &(start, end, p) in &extents {
            if start >= end {
                return Err(FunctionError::Boundary {
                    section,
                    offset: start,
                });
            }
            let first = a.offsets.partition_point(|&o| o < start);
            let last = a.offsets.partition_point(|&o| o < end);
            if a.offsets.get(first) != Some(&start)
                || last == first
                || a.offsets[last - 1] + a.lengths[last - 1] != end
            {
                return Err(FunctionError::Boundary {
                    section,
                    offset: if a.offsets.get(first) == Some(&start) {
                        end
                    } else {
                        start
                    },
                });
            }
            if first > at {
                plan.pieces.push(PlannedPiece::Items(at..first));
            }
            at = last;
            let index = functions.len();
            let (function, blocks) = blocks_of(
                a,
                section,
                first..last,
                &targets,
                &referred,
                &tables,
                &direct,
                &mut label_before,
                &positions,
                frozen,
                &mut module,
            );
            let mut function = function;
            function.symbols = symbols_at
                .get(&(section.0, start))
                .cloned()
                .unwrap_or_default();
            function.unwind = p.map(|p| metadata::unwind(&module, &positions, &pdata[p], machine));
            let end_label = function.end;
            functions.push(function);
            entries.push((section, start));
            layout_extents.push((first..last, index));
            plan.pieces.push(PlannedPiece::Function {
                function: index,
                blocks,
                end: end_label,
            });
        }
        if at < a.kinds.len() {
            plan.pieces.push(PlannedPiece::Items(at..a.kinds.len()));
        }

        // Displaced references that land in this section.
        for f in found_here {
            if f.addend == 0 || f.distance {
                continue;
            }
            let t = f.target.1;
            let from = positions.symbols[f.symbol.0 as usize].map(|p| p.1);
            // (At its function's end, from inside it: its end label.)
            let at_end = from.and_then(|o| {
                // (The last function starting at or before the symbol.)
                let k = layout_extents.partition_point(|(r, _)| a.offsets[r.start] <= o);
                let (r, index) = layout_extents.get(k.checked_sub(1)?)?;
                let e = a.offsets[r.end - 1] + a.lengths[r.end - 1];
                (e == t && o < e).then_some(index)
            });
            let (target, offset) = if let Some(index) = at_end {
                (functions[*index].end, 0)
            } else if t == a.size {
                let l = *plan.end.get_or_insert_with(|| module.label());
                (l, 0)
            } else if let Some(k) = a.item_at(t) {
                let l = match label_before[k] {
                    Some(l) => l,
                    None => {
                        let l = module.label();
                        label_before[k] = Some(l);
                        plan.inserts.entry(k).or_default().push(l);
                        l
                    }
                };
                (l, t - a.offsets[k])
            } else {
                continue;
            };
            displaced.push(DisplacedReference {
                location: f.location,
                symbol: f.symbol,
                target,
                offset,
            });
        }
        layouts.push(CodeLayout {
            section,
            pieces: Vec::new(),
        });
        plans.push((i, plan));
    }

    // Each section's code, rebuilt with the labels inserted; indexes
    // remapped.
    let mut new_indexes: Vec<Option<Vec<usize>>> = (0..n).map(|_| None).collect();
    for ((i, plan), layout) in plans.iter().zip(&mut layouts) {
        let Contents::Code(code) = &module.sections[*i].contents else {
            continue;
        };
        let rebuilt = turbonop_isa_code::any::visit(
            &isa,
            Rebuild {
                code,
                plan,
                labels: module.labels,
            },
        )
        .ok_or(FunctionError::Layout {
            section: section_id(*i),
        })?;
        layout.pieces = rebuilt.pieces;
        for (index, range, blocks) in rebuilt.functions {
            let f = &mut functions[index];
            f.items = range;
            for (b, r) in f.blocks.iter_mut().zip(blocks) {
                let shift = |k: usize| rebuilt.new_index[k];
                for d in &mut b.data {
                    d.item = shift(d.item);
                }
                b.items = r;
            }
        }
        new_indexes[*i] = Some(rebuilt.new_index);
        module.sections[*i].contents = Contents::Code(rebuilt.code);
    }
    for d in &mut displaced {
        match &mut d.location {
            ReferenceLocation::Data { .. } => {}
            ReferenceLocation::CodeData { section, item, .. }
            | ReferenceLocation::Instruction { section, item, .. } => {
                if let Some(Some(map)) = new_indexes.get(section.0 as usize) {
                    *item = map[*item];
                }
            }
        }
    }
    // Each instruction holding one must take another addend.
    for d in &displaced {
        if let ReferenceLocation::Instruction {
            section,
            item,
            field,
        } = d.location
            && let Contents::Code(code) = &module.sections[section.0 as usize].contents
        {
            let offset = analyses[section.0 as usize]
                .as_ref()
                .and_then(|a| {
                    // (The old item's offset: found by the new index.)
                    let old = new_indexes[section.0 as usize]
                        .as_ref()?
                        .iter()
                        .position(|&k| k == item)?;
                    a.offsets.get(old).copied()
                })
                .unwrap_or(0);
            if !turbonop_isa_code::any::visit(&isa, Rereferences { code, item, field }) {
                return Err(FunctionError::Reference { section, offset });
            }
        }
    }

    // Debug records.
    metadata::debug(&module, &positions, &entries, &mut functions);

    Ok(FunctionModule {
        module,
        sections: layouts,
        functions,
        displaced,
    })
}

/// Where every label and symbol is, and each section's size.
fn positions(module: &Module<'_>, analyses: &[Option<Analysis>]) -> super::raise::Positions {
    let mut labels: Vec<Option<(SectionId, u32)>> = vec![None; module.labels as usize];
    let mut sizes = Vec::with_capacity(module.sections.len());
    let mut set = |l: Label, at: (SectionId, u32)| {
        if let Some(slot) = labels.get_mut(l.0 as usize) {
            *slot = Some(at);
        }
    };
    for (i, s) in module.sections.iter().enumerate() {
        let id = SectionId(u32::try_from(i).unwrap_or(u32::MAX));
        match (&s.contents, &analyses[i]) {
            (_, Some(a)) => {
                for &(l, o) in &a.labels {
                    set(l, (id, o));
                }
                sizes.push(a.size);
            }
            (Contents::Data(d), None) => {
                for &(l, o) in &d.labels {
                    set(l, (id, o));
                }
                sizes.push(u32::try_from(d.bytes.len()).unwrap_or(u32::MAX));
            }
            (Contents::Uninitialized(u), None) => {
                for &(l, o) in &u.labels {
                    set(l, (id, u32::try_from(o).unwrap_or(u32::MAX)));
                }
                sizes.push(u32::try_from(u.size).unwrap_or(u32::MAX));
            }
            (Contents::Code(_), None) => sizes.push(0),
        }
    }
    let symbols = module
        .symbols
        .iter()
        .map(|s| match s.definition {
            Definition::Label { section, label } => labels
                .get(label.0 as usize)
                .copied()
                .flatten()
                .filter(|p| p.0 == section),
            _ => None,
        })
        .collect();
    Positions { symbols, sizes }
}

/// The section a reference is in.
fn location_section(location: &ReferenceLocation) -> SectionId {
    match *location {
        ReferenceLocation::Data { section, .. }
        | ReferenceLocation::CodeData { section, .. }
        | ReferenceLocation::Instruction { section, .. } => section,
    }
}

/// Whether sections `a` and `b` came from one object: an image's pieces
/// if the same PDB module contributed both, else always (an object's).
fn same_object(module: &Module<'_>, a: SectionId, b: SectionId) -> bool {
    let module_of = |s: SectionId| match module.sections.get(s.0 as usize).map(|s| &s.format) {
        Some(SectionFormat::Pe(p)) => Some(p.module),
        _ => None,
    };
    match (module_of(a), module_of(b)) {
        (Some(x), Some(y)) => x.is_some() && x == y,
        _ => true,
    }
}

/// Every reference to a symbol that lands in a code section raised as
/// code: in data, in code's data, and in instructions.
fn references(
    module: &Module<'_>,
    analyses: &[Option<Analysis>],
    positions: &Positions,
) -> Vec<Found> {
    let mut out = Vec::new();
    let mut add = |location, reference: &Reference, from, relative: bool| {
        let Referent::Symbol(symbol) = reference.referent else {
            return;
        };
        if let Some(target) = positions.of(reference)
            && analyses[target.0.0 as usize].is_some()
        {
            out.push(Found {
                location,
                symbol,
                addend: reference.addend,
                target,
                from,
                distance: relative && reference.addend != 0,
            });
        }
    };
    for (i, s) in module.sections.iter().enumerate() {
        let section = SectionId(u32::try_from(i).unwrap_or(u32::MAX));
        match (&s.contents, &analyses[i]) {
            (_, Some(a)) => {
                for &(item, reference, r, relative) in &a.data {
                    add(
                        ReferenceLocation::CodeData {
                            section,
                            item,
                            reference,
                        },
                        &r,
                        s.kind,
                        relative,
                    );
                }
                for &(item, field, r) in &a.fixups {
                    add(
                        ReferenceLocation::Instruction {
                            section,
                            item,
                            field,
                        },
                        &r,
                        s.kind,
                        false,
                    );
                }
            }
            (Contents::Data(d), None) => {
                for (reference, r) in d.references.iter().enumerate() {
                    add(
                        ReferenceLocation::Data { section, reference },
                        &r.reference,
                        s.kind,
                        matches!(r.field, turbonop_isa_code::DataField::Relative(_)),
                    );
                }
            }
            _ => {}
        }
    }
    out
}

/// Each section that data holds a distance to, by a symbol in it plus an
/// addend, in a field relative to itself
/// ([`DataField::Relative`](turbonop_isa_code::DataField::Relative)): a
/// jump table's entry relative to the table, whose target isn't the symbol
/// plus the addend (which may even be past the section's end).
fn distances(module: &Module<'_>, positions: &Positions, n: usize) -> Vec<bool> {
    let mut out = vec![false; n];
    let mut add = |r: &turbonop_isa_code::DataReference<turbonop_isa_any::AnyField>| {
        if matches!(r.field, turbonop_isa_code::DataField::Relative(_))
            && r.reference.addend != 0
            && let Referent::Symbol(s) = r.reference.referent
            && let Some(Some((section, _))) = positions.symbols.get(s.0 as usize)
            && let Some(slot) = out.get_mut(section.0 as usize)
        {
            *slot = true;
        }
    };
    for s in &module.sections {
        match &s.contents {
            Contents::Data(d) => d.references.iter().for_each(&mut add),
            Contents::Code(code) => {
                if let Some(isa) = &module.isa {
                    for r in turbonop_isa_code::any::visit(isa, CodeData(code)) {
                        add(&r);
                    }
                }
            }
            Contents::Uninitialized(_) => {}
        }
    }
    out
}

/// The references in a code section's data, as any instruction set's.
struct CodeData<'a>(&'a AnyCode);

impl VisitCode for CodeData<'_> {
    type Output = Vec<turbonop_isa_code::DataReference<turbonop_isa_any::AnyField>>;

    fn visit<I: AnyEncode>(self, _: &I) -> Self::Output {
        let Some(code) = I::code(self.0) else {
            return Vec::new();
        };
        code.items
            .iter()
            .filter_map(|i| match i {
                Item::Data(d) => Some(d),
                _ => None,
            })
            .flat_map(|d| d.references.iter())
            .map(|r| turbonop_isa_code::DataReference {
                offset: r.offset,
                field: r.field.map(I::any_field),
                reference: r.reference,
            })
            .collect()
    }
}

/// Whether `kind` ends a block: control may go elsewhere than on.
fn ends_block(flow: &ControlFlow) -> bool {
    matches!(
        flow.kind,
        FlowKind::Jump | FlowKind::Return | FlowKind::Call
    ) || (flow.kind == FlowKind::Trap && !flow.conditional)
}

/// The alignment data at `offset` keeps when its block moves: the largest
/// power of two that divides the offset, at most 16.
fn alignment_of(offset: u32) -> u32 {
    if offset == 0 {
        16
    } else {
        (1u32 << offset.trailing_zeros()).min(16)
    }
}

/// A function's blocks, over items `items` (old indexes), and what to
/// insert: each block's new label (if it has none) and its old range.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn blocks_of(
    a: &Analysis,
    section: SectionId,
    items: Range<usize>,
    targets: &BTreeSet<u32>,
    referred: &BTreeSet<u32>,
    tables: &BTreeSet<u32>,
    direct: &[Option<Option<u32>>],
    label_before: &mut [Option<Label>],
    positions: &Positions,
    frozen: bool,
    module: &mut Module<'_>,
) -> (Function, PlannedBlocks) {
    let start = a.offsets[items.start];
    let end = a.offsets[items.end - 1] + a.lengths[items.end - 1];
    let mut pins: Vec<super::Pin> = Vec::new();
    // Block starts: (old index of its first item, its first content item).
    let mut starts: Vec<(usize, usize)> = Vec::new();
    let mut run_start = items.start;
    // The last content item: an instruction's flow, or data.
    let mut last: Option<Option<ControlFlow>> = None;
    let mut has_bytes = false;
    for k in items.clone() {
        match a.kinds[k] {
            ItemKind::Label(_) => {}
            ItemKind::Instruction(flow) => {
                let new_block = match last {
                    None => true,
                    Some(None) => true,
                    Some(Some(f)) => {
                        ends_block(&f)
                            || targets.contains(&a.offsets[k])
                            || referred.contains(&a.offsets[k])
                    }
                };
                if new_block {
                    starts.push((
                        if starts.is_empty() {
                            items.start
                        } else {
                            run_start
                        },
                        k,
                    ));
                }
                if flow.delay != Delay::None {
                    pins.push(Pin::DelaySlot);
                }
                last = Some(Some(flow));
            }
            ItemKind::Bytes | ItemKind::Data => {
                if matches!(a.kinds[k], ItemKind::Bytes) {
                    has_bytes = true;
                }
                match last {
                    None => {
                        pins.push(Pin::StartsWithData);
                        starts.push((items.start, k));
                    }
                    Some(Some(f)) if f.falls_through() => pins.push(Pin::FallsIntoData),
                    _ => {}
                }
                last = Some(None);
            }
        }
        if !matches!(a.kinds[k], ItemKind::Label(_)) {
            run_start = k + 1;
        }
    }
    // Each block's range and label.
    let mut planned: Vec<(Option<Label>, Range<usize>)> = Vec::with_capacity(starts.len());
    let mut labels: Vec<Label> = Vec::with_capacity(starts.len());
    for (j, &(from, first)) in starts.iter().enumerate() {
        let to = starts.get(j + 1).map_or(items.end, |s| s.0);
        let (new, label) = match label_before[first] {
            Some(l) => (None, l),
            None => {
                let l = module.label();
                label_before[first] = Some(l);
                (Some(l), l)
            }
        };
        labels.push(label);
        planned.push((new, from..to));
    }
    let end_label = module.label();
    // Block starts by offset.
    let first_offsets: Vec<u32> = starts.iter().map(|s| a.offsets[s.1]).collect();
    let block_at = |t: u32| -> Option<usize> {
        first_offsets
            .binary_search(&t)
            .ok()
            .filter(|&j| matches!(a.kinds[starts[j].1], ItemKind::Instruction(_)))
    };
    let in_function = |t: u32| start <= t && t < end;
    // The jump tables' targets: what data refers to in the function, but
    // its entry (which calls and pointers to the function name, and which
    // a raise from its object may not see).
    let table: Vec<Label> = tables
        .range(start + 1..end)
        .filter_map(|&t| block_at(t).map(|j| labels[j]))
        .collect();
    let mut blocks: Vec<Block> = Vec::with_capacity(starts.len());
    for (j, (_, range)) in planned.iter().enumerate() {
        let next = labels.get(j + 1).copied().unwrap_or(end_label);
        let last = range
            .clone()
            .rev()
            .find(|&k| !matches!(a.kinds[k], ItemKind::Label(_)));
        let mut data = Vec::new();
        let mut instruction = None;
        for k in range.clone() {
            match a.kinds[k] {
                ItemKind::Instruction(f) => instruction = Some((k, f)),
                ItemKind::Bytes | ItemKind::Data if instruction.is_some() => {
                    data.push(super::DataItem {
                        item: k,
                        alignment: alignment_of(a.offsets[k]),
                    });
                }
                _ => {}
            }
        }
        let (terminator, successors, fall_through) = match instruction {
            None => (Terminator::FallThrough, vec![next], Some(next)),
            Some((k, flow)) => {
                let mut successors = Vec::new();
                let falls = flow.falls_through();
                // (A block that ends in data doesn't fall through it.)
                let falls = falls && last == Some(k);
                let terminator = match flow.kind {
                    FlowKind::Call => Terminator::Call,
                    FlowKind::Return => Terminator::Return,
                    FlowKind::Trap if !flow.conditional => Terminator::Trap,
                    FlowKind::Jump => match flow.target {
                        Target::Direct(_) => {
                            match direct[k].flatten() {
                                Some(t) if in_function(t) => match block_at(t) {
                                    Some(b) => successors.push(labels[b]),
                                    None => pins.push(Pin::BranchIntoInstruction),
                                },
                                _ => {}
                            }
                            if flow.conditional {
                                Terminator::ConditionalBranch
                            } else {
                                Terminator::Branch
                            }
                        }
                        _ => {
                            // (Through a pointer a symbol names outside
                            // the function: a tail call. Otherwise, a jump
                            // table's.)
                            let through_symbol = a.fixups_of(k).iter().any(|f| {
                                matches!(f.2.referent, Referent::Symbol(_))
                                    && !positions
                                        .of(&f.2)
                                        .is_some_and(|(s, t)| s == section && in_function(t))
                            });
                            if !through_symbol {
                                if table.is_empty() || has_bytes {
                                    pins.push(Pin::IndirectJump);
                                }
                                successors.extend(table.iter().copied());
                            }
                            Terminator::Indirect
                        }
                    },
                    _ => Terminator::FallThrough,
                };
                let fall_through = falls.then_some(next);
                if let Some(f) = fall_through
                    && !successors.contains(&f)
                {
                    successors.push(f);
                }
                (terminator, successors, fall_through)
            }
        };
        blocks.push(Block {
            label: labels[j],
            items: range.clone(),
            terminator,
            successors,
            fall_through,
            region: None,
            data,
        });
    }
    if !a.jumps {
        pins.push(Pin::NoJump);
    }
    if frozen {
        pins.push(Pin::Distance);
    }
    let mut regions = Vec::new();
    if let Some(&reason) = pins.first() {
        regions.push(PinnedRegion {
            blocks: 0..blocks.len(),
            reason,
        });
        for b in &mut blocks {
            b.region = Some(0);
        }
    }
    let function = Function {
        section,
        symbols: Vec::new(),
        entry: labels[0],
        end: end_label,
        items: items.clone(),
        blocks,
        regions,
        unwind: None,
        debug: DebugRecords::default(),
    };
    (function, planned)
}

/// Rebuilds a section's code as a plan says.
struct Rebuild<'a> {
    code: &'a AnyCode,
    plan: &'a Plan,
    labels: u32,
}

impl VisitCode for Rebuild<'_> {
    type Output = Option<Rebuilt>;

    fn visit<I: AnyEncode>(self, _: &I) -> Option<Rebuilt> {
        let old = I::code(self.code)?;
        let hinted = old.lengths.len() == old.items.len();
        let mut code: Code<I> = Code::new(self.labels);
        let mut new_index = vec![usize::MAX; old.items.len()];
        let mut pieces = Vec::with_capacity(self.plan.pieces.len());
        let mut functions = Vec::new();
        let label = |code: &mut Code<I>, l: Label| {
            code.bind(l);
            if hinted {
                code.lengths.push(0);
            }
        };
        let copy = |code: &mut Code<I>, new_index: &mut [usize], k: usize| {
            if let Some(labels) = self.plan.inserts.get(&k) {
                for &l in labels {
                    code.bind(l);
                    if hinted {
                        code.lengths.push(0);
                    }
                }
            }
            new_index[k] = code.items.len();
            code.items.push(old.items[k].clone());
            if hinted {
                code.lengths.push(old.lengths[k]);
            }
        };
        for p in &self.plan.pieces {
            match p {
                PlannedPiece::Items(r) => {
                    let start = code.items.len();
                    for k in r.clone() {
                        copy(&mut code, &mut new_index, k);
                    }
                    pieces.push(Piece::Items(start..code.items.len()));
                }
                PlannedPiece::Function {
                    function,
                    blocks,
                    end,
                } => {
                    let start = code.items.len();
                    let mut ranges = Vec::with_capacity(blocks.len());
                    for (new, r) in blocks {
                        let block_start = code.items.len();
                        if let Some(l) = new {
                            label(&mut code, *l);
                        }
                        for k in r.clone() {
                            copy(&mut code, &mut new_index, k);
                        }
                        ranges.push(block_start..code.items.len());
                    }
                    label(&mut code, *end);
                    pieces.push(Piece::Function(*function));
                    functions.push((*function, start..code.items.len(), ranges));
                }
            }
        }
        if let Some(l) = self.plan.end {
            let start = code.items.len();
            label(&mut code, l);
            pieces.push(Piece::Items(start..code.items.len()));
        }
        if new_index.contains(&usize::MAX) {
            return None;
        }
        Some(Rebuilt {
            code: I::any_code(code),
            new_index,
            pieces,
            functions,
        })
    }
}

/// Whether the instruction at `item` takes another addend at `field`:
/// rewritten with its own, it is itself.
struct Rereferences<'a> {
    code: &'a AnyCode,
    item: usize,
    field: u32,
}

impl VisitCode for Rereferences<'_> {
    type Output = bool;

    fn visit<I: AnyEncode>(self, isa: &I) -> bool {
        let Some(code) = I::code(self.code) else {
            return false;
        };
        let Some(Item::Instruction(m)) = code.items.get(self.item) else {
            return false;
        };
        rereference(isa, m, self.field, None).is_some_and(|again| again == *m)
    }
}

/// Whether an image's symbol of `kind` starts a function: a procedure, a
/// public the PDB marks as a function (`cvpsfFunction`), or a target a
/// FIXUP record says is a function's (an object's function symbol named
/// it: x86's catch blocks, which no procedure or public names, among
/// them).
fn is_image_function(kind: crate::pe::SymbolKind) -> bool {
    use crate::pe::{DebugSymbolKind, SymbolKind};
    match kind {
        SymbolKind::Debug(DebugSymbolKind::Procedure { .. }) => true,
        SymbolKind::Debug(DebugSymbolKind::Public { flags }) => flags & 2 != 0,
        SymbolKind::Target { flags } => flags & turbonop_pdb::fixup::flags::FUNCTION != 0,
        _ => false,
    }
}

/// A machine for which `.pdata` entries are this long, if it has them.
pub(super) fn pdata_size(machine: Machine) -> Option<u32> {
    match machine {
        Machine::AMD64 => Some(12),
        Machine::ARM64 | Machine::ARM64EC | Machine::ARM64X => Some(8),
        _ => None,
    }
}
