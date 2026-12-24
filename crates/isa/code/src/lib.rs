//! Code: a run of machine instructions, the labels bound between them, and
//! data, for any instruction set that encodes ([`Encode`]); disassembled
//! from bytes ([`disassemble`]) and assembled into them ([`assemble`]).
//!
//! Both directions make and take the same [`Code`], so
//! `assemble(disassemble(bytes))` gives the bytes back: each machine
//! instruction keeps its encoding choices, and what didn't decode is kept
//! as data.
//!
//! Data in code may hold references ([`Data`]: a switch's jump table in
//! `.text`, an instruction kept as bytes with its relocation): assembling
//! writes what it can resolve and gives the rest as [`DataRelocation`]s.
//!
//! - [`disassemble`] sweeps bytes in order. A branch's (or any PC-relative)
//!   target that is an instruction of the same code becomes a [`Label`]
//!   bound before it; every other number is what the caller's
//!   [`Symbolizer`] says.
//! - [`assemble`] lays the code out from a place, resolving references to
//!   its labels itself and the rest by the caller's [`Resolver`];
//!   instructions whose length depends on their references' values (an x86
//!   `jmp`'s 2 or 5 bytes) are relaxed until the layout holds; alignment is
//!   [`Encode::padding`]; every reference it can't resolve (and every
//!   absolute one) is a [`Relocation`].
//! - [`relocate`] moves code: disassembled at one place and assembled at
//!   another, each reference held (to its own instructions, moved with
//!   them; to anything else, the same address).
//!
//! For a caller that knows only an architecture ([`turbonop_core::Arch`]),
//! [`AnyCode`] and [`any::relocate`] do the same through
//! [`turbonop_isa_any`], which picks the instruction set once per buffer.
//!
//! And sweeps ([`sweep`], [`decode`]): code decoded in order, each
//! instruction's length and flow ([`InstructionFlow`]), for any
//! architecture [`turbonop_isa_any`] reads. Control flow over them (basic
//! blocks, graphs) is `turbonop-flow`'s.

#![no_std]
#![warn(missing_docs)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::fmt;

use turbonop_isa::{
    Encode, EncodeError, Fixup, Label, Numeric, Reference, Referent, Relation, Resolver, Symbolizer,
};

pub mod any;
mod data;
mod sweep;

pub use any::AnyCode;
pub use data::{Data, DataField, DataReference, DataRelocation};
pub use sweep::{
    Flow, InstructionFlow, Mode, decode, decode_in, decodes, delay_slots, isa, little_endian,
    sweep, sweep_in,
};
/// The architectures sweeps read.
pub use turbonop_core::Arch;

/// One item of code: of machine instructions `M`, whose fields are `F`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Item<M, F> {
    /// A machine instruction.
    Instruction(M),
    /// A label, bound here: to what follows.
    Label(Label),
    /// Bytes, as they are: data, or what didn't decode.
    Bytes(Vec<u8>),
    /// Data with references (and labels) in it.
    Data(Data<F>),
    /// Padding, to the next multiple of this many bytes from the code's
    /// place.
    Align(u32),
}

/// Code: machine instructions, labels between them, and data.
pub struct Code<I: Encode> {
    /// Its items, in order.
    pub items: Vec<Item<I::MachineInstruction, I::Field>>,
    /// Each item's length when it was disassembled (an instruction's
    /// bytes; a label's 0), or none: [`assemble`] relaxes from them
    /// rather than from each instruction's shortest, so that code
    /// assembled unchanged keeps its layout. (Which length of a branch is
    /// canonical depends on the layout: a long `jae` that would be short
    /// if it were is canonical where it is, and relaxing from the shortest
    /// finds the layout where it's short.) Used only while there is one per
    /// item; one that no longer fits its item costs only that the layout
    /// found may not be the shortest.
    pub lengths: Vec<u32>,
    /// Whether [`assemble`] keeps each instruction at least its length in
    /// [`lengths`](Self::lengths), padding a shorter encoding, rather than
    /// letting it shrink: so that code whose blocks moved keeps each
    /// instruction's bytes where they were in its block (and a map from the
    /// old code to the new holds byte for byte).
    pub keep_lengths: bool,
    next_label: u32,
}

impl<I: Encode> Clone for Code<I> {
    fn clone(&self) -> Self {
        Code {
            items: self.items.clone(),
            lengths: self.lengths.clone(),
            keep_lengths: self.keep_lengths,
            next_label: self.next_label,
        }
    }
}

impl<I: Encode> fmt::Debug for Code<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Code").field("items", &self.items).finish()
    }
}

impl<I: Encode> PartialEq for Code<I> {
    fn eq(&self, other: &Self) -> bool {
        self.items == other.items
    }
}

impl<I: Encode> Eq for Code<I> {}

impl<I: Encode> Default for Code<I> {
    fn default() -> Self {
        Self::new(0)
    }
}

impl<I: Encode> Code<I> {
    /// No code; its labels are numbered from `first_label` (so that they
    /// don't meet the caller's).
    pub fn new(first_label: u32) -> Self {
        Code {
            items: Vec::new(),
            lengths: Vec::new(),
            keep_lengths: false,
            next_label: first_label,
        }
    }

    /// A new label, not yet bound.
    pub fn label(&mut self) -> Label {
        let l = Label(self.next_label);
        self.next_label += 1;
        l
    }

    /// The number the next new label will have.
    pub fn next_label(&self) -> u32 {
        self.next_label
    }

    /// Binds `label` here.
    pub fn bind(&mut self, label: Label) {
        self.items.push(Item::Label(label));
    }

    /// Appends a machine instruction.
    pub fn push(&mut self, m: I::MachineInstruction) {
        self.items.push(Item::Instruction(m));
    }

    /// Appends bytes.
    pub fn bytes(&mut self, bytes: &[u8]) {
        self.items.push(Item::Bytes(bytes.to_vec()));
    }

    /// Appends data with references.
    pub fn data(&mut self, data: Data<I::Field>) {
        self.items.push(Item::Data(data));
    }

    /// Pads to the next multiple of `to` bytes.
    pub fn align(&mut self, to: u32) {
        self.items.push(Item::Align(to));
    }
}

/// The labels of the code being disassembled: what an address in it is,
/// before the caller's symbolizer is asked.
struct Within<'a, S: ?Sized> {
    place: u64,
    /// How many bytes the code has.
    size: u64,
    /// Each instruction's offset, in order.
    starts: &'a [u64],
    /// Each instruction's length.
    lengths: &'a [u32],
    /// Each instruction's label, once something refers to it.
    labels: RefCell<Vec<Option<Label>>>,
    /// The labels of the offsets in bytes that didn't decode (or at the
    /// end) something refers to.
    data: RefCell<BTreeMap<u64, Label>>,
    next: RefCell<u32>,
    caller: &'a S,
}

impl<S: ?Sized> Within<'_, S> {
    fn new_label(&self) -> Label {
        let mut next = self.next.borrow_mut();
        let l = Label(*next);
        *next += 1;
        l
    }

    /// Instruction `k`'s label.
    fn instruction(&self, k: usize) -> Label {
        let mut labels = self.labels.borrow_mut();
        *labels[k].get_or_insert_with(|| self.new_label())
    }
}

impl<S: Symbolizer + ?Sized> Symbolizer for Within<'_, S> {
    fn number(&self, at: u64, value: i64) -> Option<Reference> {
        self.caller.number(at, value)
    }

    fn address(&self, address: u64) -> Reference {
        let offset = address.wrapping_sub(self.place);
        if offset > self.size {
            return self.caller.address(address);
        }
        match self.starts.binary_search(&offset) {
            Ok(k) => Reference::to(self.instruction(k)),
            // (Inside an instruction: its label, and how far in.)
            Err(k) if k > 0 && offset - self.starts[k - 1] < u64::from(self.lengths[k - 1]) => {
                Reference {
                    addend: i64::from(offset_in(offset, self.starts[k - 1])),
                    ..Reference::to(self.instruction(k - 1))
                }
            }
            Err(_) => {
                let mut data = self.data.borrow_mut();
                Reference::to(*data.entry(offset).or_insert_with(|| self.new_label()))
            }
        }
    }
}

/// How far `offset` is past `start` (less than an instruction's length).
#[allow(clippy::cast_possible_truncation)] // (Less than a u32 length.)
fn offset_in(offset: u64, start: u64) -> u32 {
    (offset - start) as u32
}

/// `bytes`, at `place`, as code: its instructions in order (from the
/// start, as they decode), what doesn't decode as bytes (an
/// [`ALIGNMENT`](turbonop_isa::Isa::ALIGNMENT)'s worth at a time, joined),
/// and a label wherever something in it refers to it: before an
/// instruction (one inside an instruction is its label and how far in),
/// in bytes, or at the end. Labels are numbered from `first_label`; other
/// numbers are what `symbols` says.
pub fn disassemble<I: Encode, S: Symbolizer + ?Sized>(
    isa: &I,
    cx: &I::Context,
    bytes: &[u8],
    place: u64,
    first_label: u32,
    symbols: &S,
) -> Code<I> {
    // Where each instruction starts, and each run of bytes that doesn't
    // decode.
    let mut decoded: Vec<(u64, I::EncodedInstruction)> = Vec::new();
    let mut runs: Vec<(usize, usize)> = Vec::new();
    let mut at = 0usize;
    while at < bytes.len() {
        let pc = place.wrapping_add(at as u64);
        match isa.decode(cx, &bytes[at..], pc) {
            Ok(i) => {
                let len = I::len(&i).max(1);
                decoded.push((at as u64, i));
                at += len;
            }
            Err(_) => {
                let len = I::ALIGNMENT.max(1).min(bytes.len() - at);
                match runs.last_mut() {
                    Some(run) if run.1 == at => run.1 += len,
                    _ => runs.push((at, at + len)),
                }
                at += len;
            }
        }
    }
    let starts: Vec<u64> = decoded.iter().map(|d| d.0).collect();
    let lengths: Vec<u32> = decoded
        .iter()
        .map(|d| u32::try_from(I::len(&d.1).max(1)).unwrap_or(u32::MAX))
        .collect();
    let within = Within {
        place,
        size: bytes.len() as u64,
        starts: &starts,
        lengths: &lengths,
        labels: RefCell::new(vec![None; starts.len()]),
        data: RefCell::new(BTreeMap::new()),
        next: RefCell::new(first_label),
        caller: symbols,
    };
    let machines: Vec<I::MachineInstruction> = decoded
        .iter()
        .map(|(offset, i)| isa.machine_instruction(cx, i, place.wrapping_add(*offset), &within))
        .collect();
    let labels = within.labels.into_inner();
    let data: Vec<(u64, Label)> = within.data.into_inner().into_iter().collect();
    let mut code = Code::new(within.next.into_inner());
    let mut data = data.into_iter().peekable();
    let mut runs = runs.into_iter().peekable();
    for (((offset, _), length), (m, label)) in decoded
        .iter()
        .zip(&lengths)
        .zip(machines.into_iter().zip(labels))
    {
        while let Some(&(start, end)) = runs.peek()
            && (start as u64) < *offset
        {
            run(&mut code, bytes, start, end, &mut data);
            runs.next();
        }
        if let Some(l) = label {
            code.bind(l);
        }
        code.push(m);
        code.lengths.resize(code.items.len() - 1, 0);
        code.lengths.push(*length);
    }
    for (start, end) in runs {
        run(&mut code, bytes, start, end, &mut data);
    }
    // (At the end.)
    for (_, l) in data {
        code.bind(l);
    }
    // (Labels' and bytes' lengths are their own.)
    code.lengths.resize(code.items.len(), 0);
    code
}

/// Bytes `start..end`, with the labels in them bound where they are.
fn run<I: Encode>(
    code: &mut Code<I>,
    bytes: &[u8],
    start: usize,
    end: usize,
    labels: &mut core::iter::Peekable<alloc::vec::IntoIter<(u64, Label)>>,
) {
    let mut from = start;
    while let Some(&(at, l)) = labels.peek()
        && at < end as u64
    {
        // (Labels are only in runs, or at the end: `at` is in this one.)
        let at = usize::try_from(at).unwrap_or(end).clamp(from, end);
        if at > from {
            code.bytes(&bytes[from..at]);
            from = at;
        }
        code.bind(l);
        labels.next();
    }
    if end > from {
        code.bytes(&bytes[from..end]);
    }
}

/// A reference assembling couldn't resolve (or an absolute one, which an
/// image must relocate): where in the section, and its fixup.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Relocation<F> {
    /// The instruction's offset in the section (the field's is
    /// `offset + fixup.offset`).
    pub offset: u64,
    /// What, and in which field.
    pub fixup: Fixup<F>,
}

/// Assembled code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section<F> {
    /// Its bytes.
    pub bytes: Vec<u8>,
    /// Each label bound in it, and its offset.
    pub labels: Vec<(Label, u64)>,
    /// Each item's offset, by the item's index in the code.
    pub items: Vec<u64>,
    /// What's left to resolve in its instructions.
    pub relocations: Vec<Relocation<F>>,
    /// What's left to resolve in its data.
    pub data_relocations: Vec<DataRelocation<F>>,
}

/// Why code didn't assemble.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AssembleError {
    /// Item `item` didn't encode.
    Encode {
        /// Which item.
        item: usize,
        /// Why.
        error: EncodeError,
    },
    /// A label is bound twice.
    Rebound(Label),
    /// Item `item` aligns to 0, or to more than 2³¹ bytes.
    Alignment {
        /// Which item.
        item: usize,
    },
    /// The code is another instruction set's ([`AnyCode::assemble`]).
    InstructionSet,
}

impl fmt::Display for AssembleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AssembleError::Encode { item, error } => write!(f, "item {item}: {error}"),
            AssembleError::Rebound(l) => write!(f, "label {} bound twice", l.0),
            AssembleError::Alignment { item } => write!(f, "item {item}: bad alignment"),
            AssembleError::InstructionSet => f.write_str("the code is another instruction set's"),
        }
    }
}

impl core::error::Error for AssembleError {}

/// References to the code's own labels, at a layout; the rest by the
/// caller.
struct Layout<'a, R: ?Sized> {
    place: u64,
    /// Each bound label's offset, by its slot (`None`: not bound here).
    offsets: &'a [Option<u64>],
    slots: &'a LabelSlots,
    caller: &'a R,
}

impl<R: Resolver + ?Sized> Resolver for Layout<'_, R> {
    #[allow(clippy::cast_possible_wrap)] // An address's bits.
    fn value(&self, r: &Reference) -> Option<i64> {
        if let (Referent::Label(l), Relation::Address) = (r.referent, r.relation)
            && let Some(k) = self.slots.slot(l)
            && let Some(Some(offset)) = self.offsets.get(k)
        {
            return Some((self.place.wrapping_add(*offset) as i64).wrapping_add(r.addend));
        }
        self.caller.value(r)
    }
}

/// How many times the layout is redone, each instruction at its last
/// length, before lengths may only grow (and a shorter encoding is
/// padded).
const SETTLE: usize = 16;

/// `code`, laid out from `place`, as bytes: references to its labels
/// resolved, the rest by `resolver`, what can't be (and absolute ones) as
/// relocations.
///
/// # Errors
///
/// [`AssembleError`]: an item didn't encode (its index, and why); a label
/// is bound twice; an alignment isn't a power-of-two-free positive number
/// (0, or above 2³¹).
pub fn assemble<I: Encode, R: Resolver + ?Sized>(
    isa: &I,
    cx: &I::Context,
    code: &Code<I>,
    place: u64,
    resolver: &R,
) -> Result<Section<I::Field>, AssembleError> {
    let items = &code.items;
    let slots = LabelSlots::of(items)?;
    // Each instruction's length, to start: as it was disassembled, else
    // its shortest.
    let hinted = code.lengths.len() == items.len();
    let mut lengths: Vec<u64> = items
        .iter()
        .enumerate()
        .map(|(k, i)| match i {
            Item::Instruction(_) if hinted => u64::from(code.lengths[k]),
            Item::Instruction(m) => u64::from(isa.lengths(cx, m).shortest),
            Item::Bytes(b) => b.len() as u64,
            Item::Data(d) => d.bytes.len() as u64,
            _ => 0,
        })
        .collect();
    let mut scratch = vec![0u8; I::MAX_LENGTH.max(64)];
    let mut pass = 0;
    loop {
        let offsets = layout(items, &lengths, place, &slots)?;
        let resolve = Layout {
            place,
            offsets: &offsets.labels,
            slots: &slots,
            caller: resolver,
        };
        let mut changed = false;
        for (k, item) in items.iter().enumerate() {
            let Item::Instruction(m) = item else { continue };
            let at = place.wrapping_add(offsets.items[k]);
            let len = encode_into(isa, cx, m, at, &resolve, &mut scratch, k, |_| {})? as u64;
            let keep = if pass < SETTLE && !(hinted && code.keep_lengths) {
                len
            } else {
                len.max(lengths[k])
            };
            if keep != lengths[k] {
                lengths[k] = keep;
                changed = true;
            }
        }
        pass += 1;
        if !changed {
            return emit(
                isa,
                cx,
                items,
                &lengths,
                &offsets,
                place,
                &resolve,
                &mut scratch,
            );
        }
    }
}

/// The labels an item binds: a label, or those in data.
/// Where [`assemble`] keeps each label bound in the code: by its number
/// from the least, where the numbers are dense enough; else by its rank
/// among them. (A module numbers its labels across its sections, and
/// labels bound later, such as layer 3's blocks', take numbers far from
/// the section's first: a table spanning them would cost each section
/// the module's every label.)
enum LabelSlots {
    Dense { first: u32, span: usize },
    Sparse(Vec<u32>),
}

impl LabelSlots {
    /// The labels `items` bind.
    ///
    /// # Errors
    ///
    /// [`AssembleError::Rebound`]: a label is bound twice (the first so
    /// bound, in the items' order).
    fn of<M, F>(items: &[Item<M, F>]) -> Result<LabelSlots, AssembleError> {
        let (first, last, count) = items
            .iter()
            .flat_map(bound_labels)
            .fold((u32::MAX, 0u32, 0usize), |(a, b, n), l| {
                (a.min(l.0), b.max(l.0), n + 1)
            });
        let slots = if first == u32::MAX {
            LabelSlots::Dense { first: 0, span: 0 }
        } else {
            let span = (last - first) as usize + 1;
            if span <= count.saturating_mul(4).saturating_add(64) {
                LabelSlots::Dense { first, span }
            } else {
                let mut numbers: Vec<u32> =
                    items.iter().flat_map(bound_labels).map(|l| l.0).collect();
                numbers.sort_unstable();
                numbers.dedup();
                LabelSlots::Sparse(numbers)
            }
        };
        let mut bound = vec![false; slots.len()];
        for l in items.iter().flat_map(bound_labels) {
            let Some(seen) = slots.slot(l).and_then(|k| bound.get_mut(k)) else {
                continue;
            };
            if *seen {
                return Err(AssembleError::Rebound(l));
            }
            *seen = true;
        }
        Ok(slots)
    }

    fn len(&self) -> usize {
        match self {
            LabelSlots::Dense { span, .. } => *span,
            LabelSlots::Sparse(numbers) => numbers.len(),
        }
    }

    /// Label `l`'s slot, if the code binds it.
    fn slot(&self, l: Label) -> Option<usize> {
        match self {
            LabelSlots::Dense { first, span } => {
                let k = l.0.checked_sub(*first)? as usize;
                (k < *span).then_some(k)
            }
            LabelSlots::Sparse(numbers) => numbers.binary_search(&l.0).ok(),
        }
    }
}

fn bound_labels<M, F>(item: &Item<M, F>) -> impl Iterator<Item = Label> + '_ {
    let (one, data): (Option<Label>, &[(Label, u32)]) = match item {
        Item::Label(l) => (Some(*l), &[]),
        Item::Data(d) => (None, &d.labels),
        _ => (None, &[]),
    };
    one.into_iter().chain(data.iter().map(|(l, _)| *l))
}

/// How many times [`assemble_in_own_context`] assembles code, each time in
/// the context its last bytes give, before it takes the last.
const CONTEXT_PASSES: usize = 8;

/// [`assemble`], in the context the code's own bytes give at `place`
/// ([`Isa::context`](turbonop_isa::Isa::context)): T32's IT blocks are
/// keyed by address, so code moved or built has its context only once it
/// is laid out. Assembled first in `context`, then again in the context
/// of its bytes until they hold (once, if the instruction set has no
/// context).
///
/// # Errors
///
/// As [`assemble`]'s.
pub fn assemble_in_own_context<I: Encode, R: Resolver + ?Sized>(
    isa: &I,
    context: I::Context,
    code: &Code<I>,
    place: u64,
    resolver: &R,
) -> Result<Section<I::Field>, AssembleError> {
    let mut section = assemble(isa, &context, code, place, resolver)?;
    if size_of::<I::Context>() == 0 {
        return Ok(section);
    }
    for _ in 1..CONTEXT_PASSES {
        let again = assemble(
            isa,
            &isa.context(&section.bytes, place),
            code,
            place,
            resolver,
        )?;
        if again.bytes == section.bytes {
            return Ok(again);
        }
        section = again;
    }
    Ok(section)
}

/// `bytes`, code at `from`, at `to` instead: disassembled, each reference
/// held ([`Numeric`]'s: to its own instructions, labels that move with
/// them; to anything else, the same address), and assembled at `to`, in
/// the context its bytes give there. `from == to` is the round trip: the
/// bytes, exactly.
///
/// # Errors
///
/// [`AssembleError`]: an instruction doesn't encode at `to` (a branch out
/// of the code no longer reaches its target).
pub fn relocate<I: Encode>(
    isa: &I,
    bytes: &[u8],
    from: u64,
    to: u64,
) -> Result<Section<I::Field>, AssembleError> {
    let code = disassemble(isa, &isa.context(bytes, from), bytes, from, 0, &Numeric);
    assemble_in_own_context(isa, isa.context(bytes, to), &code, to, &Numeric)
}

/// Where each item and each label is, with these lengths.
struct Offsets {
    items: Vec<u64>,
    labels: Vec<Option<u64>>,
}

fn layout<M, F>(
    items: &[Item<M, F>],
    lengths: &[u64],
    place: u64,
    slots: &LabelSlots,
) -> Result<Offsets, AssembleError> {
    let mut at = 0u64;
    let mut out = Offsets {
        items: Vec::with_capacity(items.len()),
        labels: vec![None; slots.len()],
    };
    let mut set = |l: Label, at: u64| {
        if let Some(slot) = slots.slot(l).and_then(|k| out.labels.get_mut(k)) {
            *slot = Some(at);
        }
    };
    for (k, item) in items.iter().enumerate() {
        out.items.push(at);
        match item {
            Item::Label(l) => set(*l, at),
            Item::Data(d) => {
                for (l, offset) in &d.labels {
                    set(*l, at + u64::from(*offset));
                }
                at += lengths[k];
            }
            Item::Align(to) => at += padding_to(place, at, *to, k)?,
            _ => at += lengths[k],
        }
    }
    Ok(out)
}

/// How many bytes pad offset `at` (from `place`) to a multiple of `to`.
fn padding_to(place: u64, at: u64, to: u32, item: usize) -> Result<u64, AssembleError> {
    if to == 0 || to > 1 << 31 {
        return Err(AssembleError::Alignment { item });
    }
    let to = u64::from(to);
    let address = place.wrapping_add(at);
    Ok((to - address % to) % to)
}

#[allow(clippy::too_many_arguments)]
fn encode_into<I: Encode, R: Resolver + ?Sized>(
    isa: &I,
    cx: &I::Context,
    m: &I::MachineInstruction,
    at: u64,
    resolve: &R,
    scratch: &mut Vec<u8>,
    item: usize,
    mut fixups: impl FnMut(Fixup<I::Field>),
) -> Result<usize, AssembleError> {
    loop {
        match isa.encode(cx, m, at, resolve, scratch, &mut fixups) {
            Ok(i) => return Ok(I::len(&i)),
            Err(EncodeError::Truncated { needed }) if needed as usize > scratch.len() => {
                scratch.resize(needed as usize, 0);
            }
            Err(error) => return Err(AssembleError::Encode { item, error }),
        }
    }
}

// (Offsets and lengths are of bytes in memory: they fit a usize.)
#[allow(clippy::too_many_arguments, clippy::cast_possible_truncation)]
fn emit<I: Encode, R: Resolver + ?Sized>(
    isa: &I,
    cx: &I::Context,
    items: &[Item<I::MachineInstruction, I::Field>],
    lengths: &[u64],
    offsets: &Offsets,
    place: u64,
    resolve: &R,
    scratch: &mut Vec<u8>,
) -> Result<Section<I::Field>, AssembleError> {
    let mut section = Section {
        bytes: Vec::new(),
        labels: Vec::new(),
        items: offsets.items.clone(),
        relocations: Vec::new(),
        data_relocations: Vec::new(),
    };
    for (k, item) in items.iter().enumerate() {
        let offset = offsets.items[k];
        match item {
            Item::Label(l) => section.labels.push((*l, offset)),
            Item::Bytes(b) => section.bytes.extend_from_slice(b),
            Item::Data(d) => {
                let start = section.bytes.len();
                section.bytes.extend_from_slice(&d.bytes);
                for (l, at) in &d.labels {
                    section.labels.push((*l, offset + u64::from(*at)));
                }
                for r in &d.references {
                    let at = offset + u64::from(r.offset);
                    let bytes = section
                        .bytes
                        .get_mut(start + r.offset as usize..)
                        .unwrap_or_default();
                    let written = data::write(
                        isa,
                        r.field,
                        &r.reference,
                        place.wrapping_add(at),
                        resolve,
                        bytes,
                    )
                    .map_err(|error| AssembleError::Encode { item: k, error })?;
                    if !written || data::absolute(r.field, &r.reference) {
                        section.data_relocations.push(DataRelocation {
                            offset: at,
                            field: r.field,
                            reference: r.reference,
                        });
                    }
                }
            }
            Item::Align(to) => {
                let n = padding_to(place, offset, *to, k)? as usize;
                pad(isa, cx, &mut section.bytes, n, k)?;
            }
            Item::Instruction(m) => {
                let mut relocations = Vec::new();
                let at = place.wrapping_add(offset);
                let len = encode_into(isa, cx, m, at, resolve, scratch, k, |f| {
                    relocations.push(Relocation { offset, fixup: f });
                })?;
                section.bytes.extend_from_slice(&scratch[..len]);
                section.relocations.extend(relocations);
                // (Settled at a longer length: the rest is padding.)
                pad(isa, cx, &mut section.bytes, lengths[k] as usize - len, k)?;
            }
        }
    }
    Ok(section)
}

fn pad<I: Encode>(
    isa: &I,
    cx: &I::Context,
    bytes: &mut Vec<u8>,
    n: usize,
    item: usize,
) -> Result<(), AssembleError> {
    if n == 0 {
        return Ok(());
    }
    let start = bytes.len();
    bytes.resize(start + n, 0);
    isa.padding(cx, &mut bytes[start..])
        .map_err(|error| AssembleError::Encode { item, error })
}
