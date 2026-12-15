//! Functions of blocks lowered to code: each function's blocks in a given
//! order, with jumps where control no longer falls through; the module's
//! code sections rebuilt from them, and displaced references' addends
//! written for the new layout.

use alloc::vec;
use alloc::vec::Vec;

use turbonop_isa::{Fixup, Label, Reference, Referent, SectionId, Symbolizer, Unresolved};
use turbonop_isa_any::AnyIsa;
use turbonop_isa_code::any::{AnyEncode, VisitCode};
use turbonop_isa_code::{AnyCode, Code, Item};

use turbonop_codeview::rebuild::{CodeMap, Widening};

use super::rebuild::{Kept, ProcedureMap, RebuiltProcedure};
use super::{Function, FunctionModule, Piece, ReferenceLocation};
use crate::error::LowerError;
use crate::module::{Contents, Definition, Module, Section, Uninitialized};

/// A module lowered from functions of blocks.
#[derive(Clone, Debug)]
pub struct Lowered<'data> {
    /// The module, its code sections rebuilt.
    pub module: Module<'data>,
    /// For each of [`FunctionModule::sections`], each new item's index
    /// before lowering; `None` for what lowering added (a jump, an
    /// alignment).
    pub origins: Vec<Vec<Option<usize>>>,
    /// From [`FunctionModule::lower_with_metadata`]: each function's code
    /// map, if its blocks moved (else empty, or `None`).
    pub maps: Vec<Option<CodeMap>>,
    /// From [`FunctionModule::lower_with_metadata`]: the functions kept in
    /// their original order, and why.
    pub kept: Vec<Kept>,
    /// From [`FunctionModule::lower_with_metadata`]: the lexical blocks
    /// widened (`S_BLOCK32` holds one range), by function.
    pub widenings: Vec<(usize, Widening)>,
    /// From [`FunctionModule::lower_with_metadata`]: the procedures over
    /// several functions with a moved one, and their joined maps.
    pub procedures: Vec<ProcedureMap>,
    /// From [`FunctionModule::lower_with_metadata`]: every procedure whose
    /// records were rebuilt, and the map they were rebuilt over.
    pub rebuilt: Vec<RebuiltProcedure>,
}

impl<'data> FunctionModule<'data> {
    /// Function `function`'s code, its blocks in `order` (indexes into its
    /// blocks: each once, the entry first, each pinned region whole and in
    /// order): each block's items, an unconditional jump after a block
    /// whose fall-through isn't next, and its end label. In the original
    /// order ([`Function::identity`]), its items as they were.
    ///
    /// # Errors
    ///
    /// [`LowerError::Order`]: `order` isn't such an order;
    /// [`LowerError::NoJump`]: a jump is needed and the instruction set has
    /// none to add.
    pub fn lower_function(&self, function: usize, order: &[usize]) -> Result<AnyCode, LowerError> {
        let f = self
            .functions
            .get(function)
            .ok_or(LowerError::Order { function })?;
        check_order(f, function, order)?;
        let isa = self
            .module
            .isa
            .as_ref()
            .ok_or(LowerError::NoInstructionSet { section: f.section })?;
        let Contents::Code(code) = &self.module.sections[f.section.0 as usize].contents else {
            return Err(LowerError::NoInstructionSet { section: f.section });
        };
        turbonop_isa_code::any::visit(
            isa,
            LowerSection {
                code,
                functions: &self.functions,
                pieces: &[Piece::Function(function)],
                orders: &|_| order,
                align: !is_identity(order),
                keep_lengths: false,
            },
        )
        .map(|(code, _)| code)
    }

    /// The module, each function's blocks in `orders[function]` (as
    /// [`lower_function`](Self::lower_function) takes; the original order
    /// for a function with none). A code section whose functions are all
    /// in their original order is its code as it was (with the labels
    /// raising bound); in one that isn't, data in
    /// functions keeps its alignment ([`DataItem`](super::DataItem)), and
    /// every displaced reference to it gets the addend the new layout
    /// gives it.
    ///
    /// # Errors
    ///
    /// [`LowerError`]: an order isn't one; a jump is needed and the
    /// instruction set has none; a section's code doesn't assemble; or a
    /// displaced reference in an instruction doesn't take its new addend.
    pub fn lower(&self, orders: &[Vec<usize>]) -> Result<Lowered<'data>, LowerError> {
        self.lower_code(orders, false)
    }

    /// [`lower`](Self::lower); with `keep_lengths`, a moved section's
    /// instructions don't shrink ([`Code::keep_lengths`]).
    pub(super) fn lower_code(
        &self,
        orders: &[Vec<usize>],
        keep_lengths: bool,
    ) -> Result<Lowered<'data>, LowerError> {
        let identity: Vec<Vec<usize>> = Vec::new();
        let order_of = |f: usize| -> &[usize] {
            match orders.get(f) {
                Some(o) => o,
                None => identity.get(f).map_or(&[], |o| &o[..]),
            }
        };
        // Each code section's functions' orders checked, and whether any
        // moved.
        let checked: Vec<Result<bool, LowerError>> = self
            .sections
            .iter()
            .map(|layout| {
                let mut any = false;
                for p in &layout.pieces {
                    if let Piece::Function(f) = *p {
                        let order = order_of(f);
                        if !order.is_empty() {
                            check_order(&self.functions[f], f, order)?;
                            any |= !is_identity(order);
                        }
                    }
                }
                Ok(any)
            })
            .collect();
        let moved: Vec<bool> = checked.iter().map(|c| matches!(c, Ok(true))).collect();
        // The module, but for the code sections lowering makes again (each
        // a placeholder until it is).
        let mut lowered_here = vec![false; self.module.sections.len()];
        for layout in &self.sections {
            if let Some(slot) = lowered_here.get_mut(layout.section.0 as usize) {
                *slot = true;
            }
        }
        let mut module = Module {
            isa: self.module.isa.clone(),
            sections: self
                .module
                .sections
                .iter()
                .zip(&lowered_here)
                .map(|(s, &here)| {
                    if here {
                        Section {
                            name: s.name.clone(),
                            kind: s.kind,
                            alignment: s.alignment,
                            flags: s.flags,
                            contents: Contents::Uninitialized(Uninitialized::default()),
                            format: s.format.clone(),
                        }
                    } else {
                        s.clone()
                    }
                })
                .collect(),
            symbols: self.module.symbols.clone(),
            groups: self.module.groups.clone(),
            labels: self.module.labels,
            format: self.module.format.clone(),
        };
        // Each code section lowered, in parallel.
        let isa = self.module.isa.as_ref();
        let indexes: Vec<usize> = (0..self.sections.len()).collect();
        let lowered = turbonop_par::map_balanced(&indexes, 16, |&k| {
            if checked[k].is_err() {
                return Ok(None);
            }
            let layout = &self.sections[k];
            let s = layout.section.0 as usize;
            let missing = LowerError::NoInstructionSet {
                section: layout.section,
            };
            let Some(Section {
                contents: Contents::Code(code),
                ..
            }) = self.module.sections.get(s)
            else {
                return Err(missing);
            };
            let isa = isa.ok_or(missing)?;
            turbonop_isa_code::any::visit(
                isa,
                LowerSection {
                    code,
                    functions: &self.functions,
                    pieces: &layout.pieces,
                    orders: &|f| order_of(f),
                    align: moved[k],
                    keep_lengths: moved[k] && keep_lengths,
                },
            )
            .map(Some)
        });
        let mut origins = Vec::with_capacity(self.sections.len());
        let mut changed = vec![false; module.sections.len()];
        // (The first error by section, an order's before its code's.)
        for ((layout, result), check) in self.sections.iter().zip(lowered).zip(checked) {
            let s = layout.section.0 as usize;
            let any = check?;
            let (code, from) = result?.ok_or(LowerError::Layout)?;
            module.sections[s].contents = Contents::Code(code);
            changed[s] = any;
            origins.push(from);
        }
        if changed.iter().any(|&c| c) {
            self.displace(&mut module, &changed, &origins)?;
        }
        Ok(Lowered {
            module,
            origins,
            maps: Vec::new(),
            kept: Vec::new(),
            widenings: Vec::new(),
            procedures: Vec::new(),
            rebuilt: Vec::new(),
        })
    }

    /// The displaced references to changed sections, given the addends the
    /// new layout gives them.
    fn displace(
        &self,
        module: &mut Module<'data>,
        changed: &[bool],
        origins: &[Vec<Option<usize>>],
    ) -> Result<(), LowerError> {
        let Some(isa) = module.isa.clone() else {
            return Ok(());
        };
        // Each changed section's labels' offsets.
        let mut offsets: Vec<Option<u64>> = vec![None; module.labels as usize];
        let wanted: Vec<usize> = (0..module.sections.len())
            .filter(|&s| changed[s] && matches!(module.sections[s].contents, Contents::Code(_)))
            .collect();
        let sections = &module.sections;
        let assembled = turbonop_par::map_balanced(&wanted, 16, |&s| {
            let Contents::Code(code) = &sections[s].contents else {
                return Ok(Vec::new());
            };
            let id = SectionId(u32::try_from(s).unwrap_or(u32::MAX));
            code.assemble(&isa, 0, &Own(id))
                .map(|a| a.labels)
                .map_err(|error| LowerError::Assemble { section: id, error })
        });
        for labels in assembled {
            for (l, o) in labels? {
                if let Some(slot) = offsets.get_mut(l.0 as usize) {
                    *slot = Some(o);
                }
            }
        }
        // Each changed section's old item's new index.
        let mut new_index: Vec<Option<Vec<usize>>> = vec![None; module.sections.len()];
        for (layout, from) in self.sections.iter().zip(origins) {
            let s = layout.section.0 as usize;
            if !changed[s] {
                continue;
            }
            let n = from.iter().flatten().max().map_or(0, |&m| m + 1);
            let mut map = vec![usize::MAX; n];
            for (new, old) in from.iter().enumerate() {
                if let Some(old) = old {
                    map[*old] = new;
                }
            }
            new_index[s] = Some(map);
        }
        for d in &self.displaced {
            let Some(symbol) = module.symbols.get(d.symbol.0 as usize) else {
                continue;
            };
            let Definition::Label { section, label } = symbol.definition else {
                continue;
            };
            if !changed.get(section.0 as usize).copied().unwrap_or(false) {
                continue;
            }
            let offset = |l: Label| offsets.get(l.0 as usize).copied().flatten();
            let (Some(from), Some(to)) = (offset(label), offset(d.target)) else {
                return Err(LowerError::Label { symbol: d.symbol.0 });
            };
            #[allow(clippy::cast_possible_wrap)] // (Offsets in a section.)
            let addend = (to + u64::from(d.offset)) as i64 - from as i64;
            let item = |section: SectionId, item: usize| -> usize {
                match &new_index[section.0 as usize] {
                    Some(map) => map.get(item).copied().unwrap_or(usize::MAX),
                    None => item,
                }
            };
            match d.location {
                ReferenceLocation::Data { section, reference } => {
                    if let Contents::Data(data) = &mut module.sections[section.0 as usize].contents
                        && let Some(r) = data.references.get_mut(reference)
                    {
                        r.reference.addend = addend;
                    }
                }
                ReferenceLocation::CodeData {
                    section,
                    item: k,
                    reference,
                } => {
                    let k = item(section, k);
                    if let Contents::Code(code) = &mut module.sections[section.0 as usize].contents
                    {
                        turbonop_isa_code::any::visit(
                            &isa,
                            SetDataAddend {
                                code,
                                item: k,
                                reference,
                                addend,
                            },
                        );
                    }
                }
                ReferenceLocation::Instruction {
                    section,
                    item: k,
                    field,
                } => {
                    let k = item(section, k);
                    if let Contents::Code(code) = &mut module.sections[section.0 as usize].contents
                        && !turbonop_isa_code::any::visit(
                            &isa,
                            SetAddend {
                                code,
                                item: k,
                                field,
                                addend,
                            },
                        )
                    {
                        return Err(LowerError::Reference { section, item: k });
                    }
                }
            }
        }
        Ok(())
    }

    /// Every function's original order.
    pub fn identity(&self) -> Vec<Vec<usize>> {
        self.functions.iter().map(Function::identity).collect()
    }
}

/// Whether `order` is the original.
fn is_identity(order: &[usize]) -> bool {
    order.iter().enumerate().all(|(k, &b)| k == b)
}

/// Checks that `order` is one of `f`'s orders.
fn check_order(f: &Function, function: usize, order: &[usize]) -> Result<(), LowerError> {
    let error = LowerError::Order { function };
    if order.len() != f.blocks.len() || order.first() != Some(&0) {
        return Err(error);
    }
    let mut seen = vec![false; order.len()];
    for &b in order {
        if b >= seen.len() || seen[b] {
            return Err(error);
        }
        seen[b] = true;
    }
    for r in &f.regions {
        let Some(at) = order.iter().position(|&b| b == r.blocks.start) else {
            return Err(error);
        };
        if order.get(at..at + r.blocks.len()) != Some(&r.blocks.clone().collect::<Vec<_>>()[..]) {
            return Err(error);
        }
    }
    Ok(())
}

/// Lowers a section's pieces (or one function) as its instruction set's.
struct LowerSection<'a> {
    code: &'a AnyCode,
    functions: &'a [Function],
    pieces: &'a [Piece],
    orders: &'a dyn Fn(usize) -> &'a [usize],
    /// Whether data keeps its alignment with an alignment item.
    align: bool,
    /// Whether instructions keep their lengths ([`Code::keep_lengths`]).
    keep_lengths: bool,
}

impl VisitCode for LowerSection<'_> {
    type Output = Result<(AnyCode, Vec<Option<usize>>), LowerError>;

    fn visit<I: AnyEncode>(self, isa: &I) -> Self::Output {
        let old = I::code(self.code).ok_or(LowerError::Assemble {
            section: SectionId(0),
            error: turbonop_isa_code::AssembleError::InstructionSet,
        })?;
        let mut out = Out {
            hinted: old.lengths.len() == old.items.len(),
            code: {
                let mut code = Code::new(old.next_label());
                code.keep_lengths = self.keep_lengths;
                code
            },
            from: Vec::with_capacity(old.items.len()),
        };
        let cx = I::Context::default();
        for p in self.pieces {
            match p {
                Piece::Items(r) => {
                    for k in r.clone() {
                        out.copy(old, k);
                    }
                }
                Piece::Function(f) => {
                    let function = &self.functions[*f];
                    let mut order = (self.orders)(*f);
                    let identity;
                    if order.is_empty() {
                        identity = function.identity();
                        order = &identity;
                    }
                    for (p, &b) in order.iter().enumerate() {
                        let block = &function.blocks[b];
                        let items = block.items.clone();
                        for k in items.clone() {
                            // Data keeps its alignment, with the labels
                            // just before it (a literal pool's).
                            let after_label = k > items.start
                                && matches!(old.items.get(k - 1), Some(Item::Label(_)));
                            // (A pinned region keeps its own distances.)
                            if self.align && block.region.is_none() && !after_label {
                                let mut j = k;
                                while j < items.end
                                    && matches!(old.items.get(j), Some(Item::Label(_)))
                                {
                                    j += 1;
                                }
                                if let Some(d) = block.data.iter().find(|d| d.item == j)
                                    && d.alignment > 1
                                {
                                    out.push(Item::Align(d.alignment), 0, None);
                                }
                            }
                            out.copy(old, k);
                        }
                        let Some(to) = block.fall_through else {
                            continue;
                        };
                        let next = order
                            .get(p + 1)
                            .map_or(function.end, |&n| function.blocks[n].label);
                        if next != to {
                            let m = isa.jump(Reference::to(to)).ok_or(LowerError::NoJump)?;
                            let length = isa.lengths(&cx, &m).shortest;
                            out.push(Item::Instruction(m), length, None);
                        }
                    }
                    // (Its end label, its last item.)
                    if let Some(k) = function.items.end.checked_sub(1) {
                        out.copy(old, k);
                    }
                }
            }
        }
        Ok((I::any_code(out.code), out.from))
    }
}

/// Code being lowered, and where each item came from.
struct Out<I: AnyEncode> {
    /// Whether the code has each item's length (as raised).
    hinted: bool,
    code: Code<I>,
    from: Vec<Option<usize>>,
}

impl<I: AnyEncode> Out<I> {
    /// Appends `item`, of `length` (where relaxation starts), from
    /// `origin`.
    fn push(
        &mut self,
        item: Item<I::MachineInstruction, I::Field>,
        length: u32,
        origin: Option<usize>,
    ) {
        self.code.items.push(item);
        if self.hinted {
            self.code.lengths.push(length);
        }
        self.from.push(origin);
    }

    /// Appends `old`'s item `k`.
    fn copy(&mut self, old: &Code<I>, k: usize) {
        self.push(
            old.items[k].clone(),
            old.lengths.get(k).copied().unwrap_or(0),
            Some(k),
        );
    }
}

/// Resolves the section's own address; nothing else.
pub(super) struct Own(pub(super) SectionId);

impl turbonop_isa::Resolver for Own {
    fn value(&self, r: &Reference) -> Option<i64> {
        match r.referent {
            Referent::Section(s)
                if s == self.0 && r.relation == turbonop_isa::Relation::Address =>
            {
                Some(r.addend)
            }
            _ => None,
        }
    }
}

/// `m` with the reference in its field at `field` given `addend` (or
/// unchanged, if `None`): encoded with nothing resolved, and decoded with
/// each field's reference as it was. `None` if it doesn't encode or
/// decode back.
pub(super) fn rereference<I: AnyEncode>(
    isa: &I,
    m: &I::MachineInstruction,
    field: u32,
    addend: Option<i64>,
) -> Option<I::MachineInstruction> {
    /// Each field's reference, one with another addend.
    struct Fields<'a, F> {
        fixups: &'a [Fixup<F>],
        field: u32,
        addend: Option<i64>,
    }
    impl<F> Symbolizer for Fields<'_, F> {
        fn number(&self, at: u64, _: i64) -> Option<Reference> {
            let f = self.fixups.iter().find(|f| u64::from(f.offset) == at)?;
            let mut r = f.reference;
            if f.offset == self.field
                && let Some(a) = self.addend
            {
                r.addend = a;
            }
            Some(r)
        }
        #[allow(clippy::cast_possible_wrap)] // (An address's bits.)
        fn address(&self, address: u64) -> Reference {
            Reference::address(Referent::Image, address as i64)
        }
    }
    let cx = I::Context::default();
    let mut scratch = vec![0u8; I::MAX_LENGTH.max(64)];
    let mut fixups: Vec<Fixup<I::Field>> = Vec::new();
    let encoded = isa
        .encode(&cx, m, 0, &Unresolved, &mut scratch, |f| fixups.push(f))
        .ok()?;
    let len = I::len(&encoded);
    if !fixups.iter().any(|f| f.offset == field) {
        return None;
    }
    let bytes = scratch.get(..len)?;
    let cx = isa.context(bytes, 0);
    let decoded = isa.decode(&cx, bytes, 0).ok()?;
    if I::len(&decoded) != len {
        return None;
    }
    Some(isa.machine_instruction(
        &cx,
        &decoded,
        0,
        &Fields {
            fixups: &fixups,
            field,
            addend,
        },
    ))
}

/// Gives the instruction at `item` another addend at `field`.
struct SetAddend<'a> {
    code: &'a mut AnyCode,
    item: usize,
    field: u32,
    addend: i64,
}

impl VisitCode for SetAddend<'_> {
    type Output = bool;

    fn visit<I: AnyEncode>(self, isa: &I) -> bool {
        let Some(code) = I::code_mut(self.code) else {
            return false;
        };
        let Some(Item::Instruction(m)) = code.items.get_mut(self.item) else {
            return false;
        };
        match rereference(isa, m, self.field, Some(self.addend)) {
            Some(again) => {
                *m = again;
                true
            }
            None => false,
        }
    }
}

/// Gives the reference `reference` of the data at `item` another addend.
struct SetDataAddend<'a> {
    code: &'a mut AnyCode,
    item: usize,
    reference: usize,
    addend: i64,
}

impl VisitCode for SetDataAddend<'_> {
    type Output = ();

    fn visit<I: AnyEncode>(self, _: &I) {
        if let Some(code) = I::code_mut(self.code)
            && let Some(Item::Data(d)) = code.items.get_mut(self.item)
            && let Some(r) = d.references.get_mut(self.reference)
        {
            r.reference.addend = self.addend;
        }
    }
}

/// Each item's offset in `code`, and its size, assembled at 0 as lowering
/// assembles it (`section`'s own references resolved, every other one a
/// fixup).
///
/// # Errors
///
/// [`LowerError::Assemble`]: it doesn't assemble.
pub fn item_offsets(
    isa: &AnyIsa,
    code: &AnyCode,
    section: SectionId,
) -> Result<(Vec<u64>, u64), LowerError> {
    code.assemble(isa, 0, &Own(section))
        .map(|s| (s.items, s.bytes.len() as u64))
        .map_err(|error| LowerError::Assemble { section, error })
}
