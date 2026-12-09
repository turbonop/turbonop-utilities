//! Code: a run of machine instructions, the labels bound between them, and
//! data, for any instruction set that encodes ([`Encode`]); disassembled
//! from bytes ([`disassemble`]) and assembled into them ([`assemble`]).
//!
//! Both directions make and take the same [`Code`], so
//! `assemble(disassemble(bytes))` gives the bytes back: each machine
//! instruction keeps its encoding choices, and what didn't decode is kept
//! as data.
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

#![no_std]
#![warn(missing_docs)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::fmt;

use turbonop_isa::{
    Encode, EncodeError, Fixup, Label, Reference, Referent, Relation, Resolver, Symbolizer,
};

/// One item of code.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Item<M> {
    /// A machine instruction.
    Instruction(M),
    /// A label, bound here: to what follows.
    Label(Label),
    /// Bytes, as they are: data, or what didn't decode.
    Bytes(Vec<u8>),
    /// Padding, to the next multiple of this many bytes from the code's
    /// place.
    Align(u32),
}

/// Code: machine instructions, labels between them, and data.
pub struct Code<I: Encode> {
    /// Its items, in order.
    pub items: Vec<Item<I::MachineInstruction>>,
    next_label: u32,
}

impl<I: Encode> Clone for Code<I> {
    fn clone(&self) -> Self {
        Code {
            items: self.items.clone(),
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

    /// Pads to the next multiple of `to` bytes.
    pub fn align(&mut self, to: u32) {
        self.items.push(Item::Align(to));
    }
}

/// The labels of instructions within the code being disassembled: what a
/// target there is, before the caller's symbolizer is asked.
struct Within<'a, S: ?Sized> {
    place: u64,
    /// Each instruction's offset, in order.
    starts: &'a [u64],
    /// Each instruction's label, once something targets it.
    labels: RefCell<Vec<Option<Label>>>,
    next: RefCell<u32>,
    caller: &'a S,
}

impl<S: Symbolizer + ?Sized> Symbolizer for Within<'_, S> {
    fn number(&self, at: u64, value: i64) -> Option<Reference> {
        self.caller.number(at, value)
    }

    fn address(&self, address: u64) -> Reference {
        let offset = address.wrapping_sub(self.place);
        match self.starts.binary_search(&offset) {
            Ok(k) => {
                let mut labels = self.labels.borrow_mut();
                let label = *labels[k].get_or_insert_with(|| {
                    let mut next = self.next.borrow_mut();
                    let l = Label(*next);
                    *next += 1;
                    l
                });
                Reference::to(label)
            }
            Err(_) => self.caller.address(address),
        }
    }
}

/// `bytes`, at `place`, as code: its instructions in order (from the
/// start, as they decode), what doesn't decode as bytes (an
/// [`ALIGNMENT`](turbonop_isa::Isa::ALIGNMENT)'s worth at a time, joined),
/// and a label before each instruction something in it targets. Labels
/// are numbered from `first_label`; other numbers are what `symbols`
/// says.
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
    let within = Within {
        place,
        starts: &starts,
        labels: RefCell::new(vec![None; starts.len()]),
        next: RefCell::new(first_label),
        caller: symbols,
    };
    let machines: Vec<I::MachineInstruction> = decoded
        .iter()
        .map(|(offset, i)| isa.machine_instruction(cx, i, place.wrapping_add(*offset), &within))
        .collect();
    let labels = within.labels.into_inner();
    let mut code = Code::new(within.next.into_inner());
    let mut runs = runs.into_iter().peekable();
    for ((offset, _), (m, label)) in decoded.iter().zip(machines.into_iter().zip(labels)) {
        while let Some(&(start, end)) = runs.peek()
            && (start as u64) < *offset
        {
            code.bytes(&bytes[start..end]);
            runs.next();
        }
        if let Some(l) = label {
            code.bind(l);
        }
        code.push(m);
    }
    for (start, end) in runs {
        code.bytes(&bytes[start..end]);
    }
    code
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
    /// What's left to resolve.
    pub relocations: Vec<Relocation<F>>,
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
}

impl fmt::Display for AssembleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AssembleError::Encode { item, error } => write!(f, "item {item}: {error}"),
            AssembleError::Rebound(l) => write!(f, "label {} bound twice", l.0),
            AssembleError::Alignment { item } => write!(f, "item {item}: bad alignment"),
        }
    }
}

impl core::error::Error for AssembleError {}

/// References to the code's own labels, at a layout; the rest by the
/// caller.
struct Layout<'a, R: ?Sized> {
    place: u64,
    /// Each label's offset, by number (`None`: not bound here).
    offsets: &'a [Option<u64>],
    first: u32,
    caller: &'a R,
}

impl<R: Resolver + ?Sized> Resolver for Layout<'_, R> {
    #[allow(clippy::cast_possible_wrap)] // An address's bits.
    fn value(&self, r: &Reference) -> Option<i64> {
        if let (Referent::Label(l), Relation::Address) = (r.referent, r.relation)
            && let Some(k) = l.0.checked_sub(self.first)
            && let Some(Some(offset)) = self.offsets.get(k as usize)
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
    // The labels bound here, by number from the least.
    let (first, last) = items
        .iter()
        .filter_map(|i| match i {
            Item::Label(l) => Some(l.0),
            _ => None,
        })
        .fold((u32::MAX, 0u32), |(a, b), n| (a.min(n), b.max(n)));
    let span = if first == u32::MAX {
        0
    } else {
        (last - first) as usize + 1
    };
    let mut bound = vec![false; span];
    for i in items {
        if let Item::Label(l) = i {
            let k = (l.0 - first) as usize;
            if bound[k] {
                return Err(AssembleError::Rebound(*l));
            }
            bound[k] = true;
        }
    }
    // Each instruction's length, to start: its shortest.
    let mut lengths: Vec<u64> = items
        .iter()
        .map(|i| match i {
            Item::Instruction(m) => u64::from(isa.lengths(cx, m).shortest),
            Item::Bytes(b) => b.len() as u64,
            _ => 0,
        })
        .collect();
    let mut scratch = vec![0u8; I::MAX_LENGTH.max(64)];
    let mut pass = 0;
    loop {
        let offsets = layout(items, &lengths, place, first, span)?;
        let resolve = Layout {
            place,
            offsets: &offsets.labels,
            first,
            caller: resolver,
        };
        let mut changed = false;
        for (k, item) in items.iter().enumerate() {
            let Item::Instruction(m) = item else { continue };
            let at = place.wrapping_add(offsets.items[k]);
            let len = encode_into(isa, cx, m, at, &resolve, &mut scratch, k, |_| {})? as u64;
            let keep = if pass < SETTLE {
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

/// Where each item and each label is, with these lengths.
struct Offsets {
    items: Vec<u64>,
    labels: Vec<Option<u64>>,
}

fn layout<M>(
    items: &[Item<M>],
    lengths: &[u64],
    place: u64,
    first: u32,
    span: usize,
) -> Result<Offsets, AssembleError> {
    let mut at = 0u64;
    let mut out = Offsets {
        items: Vec::with_capacity(items.len()),
        labels: vec![None; span],
    };
    for (k, item) in items.iter().enumerate() {
        out.items.push(at);
        match item {
            Item::Label(l) => out.labels[(l.0 - first) as usize] = Some(at),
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
    items: &[Item<I::MachineInstruction>],
    lengths: &[u64],
    offsets: &Offsets,
    place: u64,
    resolve: &R,
    scratch: &mut Vec<u8>,
) -> Result<Section<I::Field>, AssembleError> {
    let mut section = Section {
        bytes: Vec::new(),
        labels: Vec::new(),
        relocations: Vec::new(),
    };
    for (k, item) in items.iter().enumerate() {
        let offset = offsets.items[k];
        match item {
            Item::Label(l) => section.labels.push((*l, offset)),
            Item::Bytes(b) => section.bytes.extend_from_slice(b),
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
