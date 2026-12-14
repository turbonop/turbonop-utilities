//! Machine instructions: WebAssembly instructions as values that can be
//! built, changed, and encoded ([`turbonop_isa::Encode`]).
//!
//! A [`MachineInstruction`] is an [`Opcode`], its operands
//! ([`MachineOperand`]s: a [`Reference`] for each index, typed by its
//! space: `Referent::Function`, `Referent::Type`, ...), and its
//! [`Encoding`]: each LEB128's width, where it isn't the fewest bytes.

use alloc::boxed::Box;
use alloc::vec::Vec;

use turbonop_core::leb128;
use turbonop_isa::{Certainty, EncodeError, MemoryIndex, Part, Reference, Referent, Relation};

use crate::code::{BlockType, Cursor, EncodedInstruction, HeapType, MAX_LENGTH, ValType};
use crate::encode::Field;
use crate::ops::{self, Kind, Opcode};

/// An operand of a [`MachineInstruction`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MachineOperand {
    /// A branch's label: how many blocks out (0: the innermost).
    Depth(u32),
    /// An index (its referent says which space: `Referent::Function`,
    /// `Referent::Type`, `Referent::Table`, ...), or what a number holds:
    /// a relocation's reference, in a constant (`i32.const`, `i64.const`)
    /// or a memory access's offset.
    Reference(Reference),
    /// A constant (`i32.const`, `i64.const`), or `array.new_fixed`'s
    /// count.
    Immediate(i64),
    /// A memory access's offset.
    Offset(u64),
    /// A memory access's alignment (log2 bytes).
    Alignment(u32),
    /// A lane.
    Lane(u8),
    /// An `f32` constant's bits.
    Float32(u32),
    /// An `f64` constant's bits.
    Float64(u64),
    /// A `v128` constant.
    Vector([u8; 16]),
    /// `i8x16.shuffle`'s lanes.
    Lanes([u8; 16]),
    /// A block's type.
    Block(BlockType),
    /// A heap type (`ref.null`'s, `ref.test`'s and `ref.cast`'s, whose
    /// opcode says whether null is in it).
    Heap(HeapType),
    /// A value type (typed `select`'s; `br_on_cast`'s, references).
    Value(ValType),
    /// A `try_table` catch clause.
    Catch(CatchClause),
}

/// A `try_table` catch clause, its tag a reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CatchClause {
    /// `catch`: a tag's exception, to a label.
    Catch {
        /// The tag (`Referent::Tag`).
        tag: Reference,
        /// The label.
        depth: u32,
    },
    /// `catch_ref`: likewise, with the exception's reference.
    CatchReference {
        /// The tag (`Referent::Tag`).
        tag: Reference,
        /// The label.
        depth: u32,
    },
    /// `catch_all`: any exception, to a label.
    CatchAll {
        /// The label.
        depth: u32,
    },
    /// `catch_all_ref`: likewise, with its reference.
    CatchAllReference {
        /// The label.
        depth: u32,
    },
}

impl From<Reference> for MachineOperand {
    #[inline]
    fn from(r: Reference) -> Self {
        MachineOperand::Reference(r)
    }
}

/// An index ([`Reference::index`]).
impl From<Referent> for MachineOperand {
    #[inline]
    fn from(r: Referent) -> Self {
        MachineOperand::Reference(Reference::index(r))
    }
}

impl From<BlockType> for MachineOperand {
    #[inline]
    fn from(b: BlockType) -> Self {
        MachineOperand::Block(b)
    }
}

impl From<ValType> for MachineOperand {
    #[inline]
    fn from(t: ValType) -> Self {
        MachineOperand::Value(t)
    }
}

impl From<HeapType> for MachineOperand {
    #[inline]
    fn from(h: HeapType) -> Self {
        MachineOperand::Heap(h)
    }
}

impl From<CatchClause> for MachineOperand {
    #[inline]
    fn from(c: CatchClause) -> Self {
        MachineOperand::Catch(c)
    }
}

/// How a machine instruction is encoded where its operands leave a
/// choice: the width of each LEB128 (and of each block and value type)
/// that isn't its canonical one. `Default`: canonical, which is the
/// fewest bytes, but for a reference its field holds (a relocation's,
/// left to resolve), which is padded as relocatable objects pad them: 5
/// bytes (10 for `i64.const`'s).
///
/// A preference: a width a value no longer fits (or a reference's field
/// can't be) is replaced by the canonical one.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Encoding {
    /// A prefixed opcode's number's width (0: canonical).
    pub opcode: u8,
    /// A vector's count's width (`br_table`'s, `select`'s, `try_table`'s;
    /// 0: canonical).
    pub count: u8,
    widths: Widths,
}

/// Each operand's widths: inline for the first [`INLINE`], else boxed.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Widths {
    Inline([[u8; 2]; INLINE]),
    Boxed(Box<[[u8; 2]]>),
}

const INLINE: usize = 4;

impl Default for Widths {
    fn default() -> Self {
        Widths::Inline([[0; 2]; INLINE])
    }
}

impl Encoding {
    /// Operand `operand`'s widths (0: canonical): the first, its bytes
    /// (a LEB128's; a block or value type's, 1 for a shorthand; a memory
    /// access's memory index's, 0 for none); the second, a catch clause's
    /// label's.
    pub fn width(&self, operand: usize) -> [u8; 2] {
        match &self.widths {
            Widths::Inline(w) => w.get(operand).copied().unwrap_or_default(),
            Widths::Boxed(w) => w.get(operand).copied().unwrap_or_default(),
        }
    }

    /// Sets operand `operand`'s widths (as [`width`](Self::width) gives
    /// them).
    pub fn set_width(&mut self, operand: usize, widths: [u8; 2]) {
        match &mut self.widths {
            Widths::Inline(w) if operand < INLINE => w[operand] = widths,
            Widths::Inline(_) if widths == [0; 2] => {}
            Widths::Inline(w) => {
                let mut v = w.to_vec();
                v.resize(operand + 1, [0; 2]);
                v[operand] = widths;
                self.widths = Widths::Boxed(v.into());
            }
            Widths::Boxed(w) => {
                let mut v = w.to_vec();
                if v.len() <= operand {
                    v.resize(operand + 1, [0; 2]);
                }
                v[operand] = widths;
                // (Kept as small as it can be, so that equal encodings
                // compare equal.)
                while v.len() > INLINE && v.last() == Some(&[0; 2]) {
                    v.pop();
                }
                self.widths = if v.len() <= INLINE {
                    let mut inline = [[0; 2]; INLINE];
                    inline[..v.len()].copy_from_slice(&v);
                    Widths::Inline(inline)
                } else {
                    Widths::Boxed(v.into())
                };
            }
        }
    }
}

/// A reference held for a field its bytes can't say it for: where the
/// field is, which operand it's of, and the field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Held {
    pub reference: Reference,
    /// The field's first byte, from the instruction's.
    pub offset: u32,
    pub operand: u32,
    pub field: Field,
}

/// What a machine instruction holds beyond its head: a long one's bytes,
/// and references past the first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Rest {
    /// All its bytes, if it is longer than [`MAX_LENGTH`] (else empty).
    pub bytes: Box<[u8]>,
    /// Its references but the one held inline, by offset.
    pub held: Vec<Held>,
}

/// A WebAssembly instruction as a value: its opcode, operands, and
/// encoding choices. See [`turbonop_isa::Encode`].
///
/// It holds its bytes as it encodes (each LEB128 at its width, its
/// choices in them), not its operands, which are read from them when
/// asked ([`operands`](Self::operands)); setting one encodes the operands
/// again ([`set_operand`](Self::set_operand)). An index is its own number
/// in the bytes (a [`Reference`] to it, [`Relation::Index`], is read
/// back); a reference the bytes can't say (a relocation's symbol, an
/// address, an index with an addend) is held beside them, its field 0 in
/// the bytes, and resolved as the instruction encodes. One such reference
/// is held inline; more (a `call_indirect`'s type and table both
/// relocated, `try_table`'s tags), and a vector longer than
/// [`MAX_LENGTH`] bytes (`br_table`'s), are boxed: the only allocation.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct MachineInstruction {
    pub(crate) reference: Option<Reference>,
    /// Its bytes (its head, for one longer than [`MAX_LENGTH`]).
    pub(crate) instruction: EncodedInstruction,
    /// The inline reference's field, its first byte, and its operand.
    pub(crate) field: Field,
    pub(crate) offset: u8,
    pub(crate) operand: u8,
    pub(crate) rest: Option<Box<Rest>>,
}

const _: () = assert!(size_of::<MachineInstruction>() == 88);

/// The most operands an instruction has but for its vectors.
pub const MAX_OPERANDS: usize = 4;

/// A [`MachineInstruction`]'s operands, as read from its bytes: a slice
/// (`Deref`), held inline but for a vector's.
#[derive(Clone)]
pub struct MachineOperands {
    inline: [MachineOperand; MAX_OPERANDS],
    len: usize,
    spilled: Vec<MachineOperand>,
}

impl MachineOperands {
    fn new() -> Self {
        MachineOperands {
            inline: [MachineOperand::Depth(0); MAX_OPERANDS],
            len: 0,
            spilled: Vec::new(),
        }
    }

    fn push(&mut self, o: MachineOperand) {
        if self.len < MAX_OPERANDS && self.spilled.is_empty() {
            self.inline[self.len] = o;
        } else {
            if self.spilled.is_empty() {
                self.spilled.extend_from_slice(&self.inline[..self.len]);
            }
            self.spilled.push(o);
        }
        self.len += 1;
    }

    /// The operands.
    #[inline]
    pub fn as_slice(&self) -> &[MachineOperand] {
        if self.spilled.is_empty() {
            &self.inline[..self.len]
        } else {
            &self.spilled
        }
    }

    /// The operands, to change (and give to
    /// [`MachineInstruction::set_operands`]).
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [MachineOperand] {
        if self.spilled.is_empty() {
            &mut self.inline[..self.len]
        } else {
            &mut self.spilled
        }
    }
}

impl core::ops::Deref for MachineOperands {
    type Target = [MachineOperand];

    #[inline]
    fn deref(&self) -> &[MachineOperand] {
        self.as_slice()
    }
}

impl core::ops::DerefMut for MachineOperands {
    #[inline]
    fn deref_mut(&mut self) -> &mut [MachineOperand] {
        self.as_mut_slice()
    }
}

impl core::fmt::Debug for MachineOperands {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.as_slice().fmt(f)
    }
}

impl PartialEq for MachineOperands {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for MachineOperands {}

impl<const N: usize> PartialEq<[MachineOperand; N]> for MachineOperands {
    fn eq(&self, other: &[MachineOperand; N]) -> bool {
        self.as_slice() == other
    }
}

impl<'a> IntoIterator for &'a MachineOperands {
    type Item = &'a MachineOperand;
    type IntoIter = core::slice::Iter<'a, MachineOperand>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

impl MachineInstruction {
    /// `opcode` with `operands` (for a vector, each of its items: each of
    /// `br_table`'s labels, the default last; each of `select`'s types;
    /// `try_table`'s block type, then each catch clause), checked against
    /// the opcode's immediates and encoded canonically.
    ///
    /// # Errors
    ///
    /// [`EncodeError::InvalidOperands`]: operands the opcode doesn't take
    /// (too many or too few, of the wrong kinds, an index of another
    /// space); [`EncodeError::OutOfRange`]: one that doesn't fit its
    /// field (an alignment of 64 or more, an `i32.const` past 32 bits).
    pub fn new(opcode: Opcode, operands: &[MachineOperand]) -> Result<Self, EncodeError> {
        build(opcode, operands, &Encoding::default())
    }

    /// Its opcode.
    #[inline]
    pub fn opcode(&self) -> Opcode {
        self.instruction.opcode()
    }

    /// Its whole length in bytes, as it encodes.
    #[inline]
    #[allow(clippy::len_without_is_empty)] // (Never empty.)
    pub fn len(&self) -> usize {
        self.instruction.len()
    }

    /// Its bytes as it encodes, its held references' fields 0.
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        match &self.rest {
            Some(rest) if !rest.bytes.is_empty() => &rest.bytes,
            _ => self.instruction.bytes(),
        }
    }

    /// Its references held beside its bytes: each operand's, and which
    /// operand it is.
    pub fn references(&self) -> impl Iterator<Item = (usize, Reference)> + '_ {
        self.held().map(|h| (h.operand as usize, h.reference))
    }

    /// Its held references, in order.
    pub(crate) fn held(&self) -> impl Iterator<Item = Held> + '_ {
        let inline = self.reference.map(|reference| Held {
            reference,
            offset: u32::from(self.offset),
            operand: u32::from(self.operand),
            field: self.field,
        });
        let rest = self.rest.iter().flat_map(|r| r.held.iter().copied());
        inline.into_iter().chain(rest)
    }

    /// Its operands, read from its bytes.
    pub fn operands(&self) -> MachineOperands {
        let mut out = MachineOperands::new();
        read(self.opcode(), self.bytes(), |s| out.push(s.operand));
        for h in self.held() {
            if let Some(o) = out.as_mut_slice().get_mut(h.operand as usize) {
                *o = with_reference(*o, h.reference);
            }
        }
        out
    }

    /// Operand `index`, read from its bytes.
    pub fn operand(&self, index: usize) -> Option<MachineOperand> {
        self.operands().get(index).copied()
    }

    /// Operand `index` set to `operand`: the operands encoded again, with
    /// its encoding choices where they still hold. Unchanged if they don't
    /// encode.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new)'s; [`EncodeError::InvalidOperands`] if it has
    /// no operand `index`.
    pub fn set_operand(
        &mut self,
        index: usize,
        operand: MachineOperand,
    ) -> Result<(), EncodeError> {
        let mut operands = self.operands();
        *operands
            .as_mut_slice()
            .get_mut(index)
            .ok_or(EncodeError::InvalidOperands)? = operand;
        self.set_operands(&operands)
    }

    /// Its operands replaced by `operands` (of the same opcode), as
    /// [`set_operand`](Self::set_operand).
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new)'s.
    pub fn set_operands(&mut self, operands: &[MachineOperand]) -> Result<(), EncodeError> {
        *self = build(self.opcode(), operands, &self.encoding())?;
        Ok(())
    }

    /// How it's encoded where there is a choice: each width that isn't
    /// canonical.
    pub fn encoding(&self) -> Encoding {
        let bytes = self.bytes();
        let mut e = Encoding::default();
        if ops::is_prefix(bytes.first().copied().unwrap_or(0)) {
            let mut c = Cursor::after_opcode(bytes);
            c.at = 1;
            let start = c.at;
            let code = c.u32();
            e.opcode = noncanonical(width(c.at - start), unsigned_width(u64::from(code)));
        }
        let kind = self.opcode().kind();
        let mut k = 0;
        let count = read(self.opcode(), bytes, |s| {
            let held = self.held().find(|h| h.operand as usize == k);
            let canonical = canonical_widths(role(kind, k), &s.operand, held.map(|h| h.field));
            let w = [
                noncanonical(s.widths[0], canonical[0]),
                noncanonical(s.widths[1], canonical[1]),
            ];
            if w != [0; 2] {
                e.set_width(k, w);
            }
            k += 1;
        });
        if let Some((actual, value)) = count {
            e.count = noncanonical(actual, unsigned_width(u64::from(value)));
        }
        e
    }

    /// The same operands encoded with these choices, where they hold (the
    /// canonical encoding where they don't: [`Encoding::default`] makes it
    /// canonical).
    pub fn set_encoding(&mut self, encoding: &Encoding) {
        let operands = self.operands();
        if let Ok(m) = build(self.opcode(), &operands, encoding) {
            *self = m;
        }
    }
}

impl core::fmt::Debug for MachineInstruction {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MachineInstruction")
            .field("opcode", &self.opcode())
            .field("operands", &self.operands())
            .field("bytes", &format_args!("{:02x?}", self.bytes()))
            .finish()
    }
}

/// `o` with `r` where its reference (or number) is.
fn with_reference(o: MachineOperand, r: Reference) -> MachineOperand {
    match o {
        MachineOperand::Catch(CatchClause::Catch { depth, .. }) => {
            MachineOperand::Catch(CatchClause::Catch { tag: r, depth })
        }
        MachineOperand::Catch(CatchClause::CatchReference { depth, .. }) => {
            MachineOperand::Catch(CatchClause::CatchReference { tag: r, depth })
        }
        _ => MachineOperand::Reference(r),
    }
}

/// `actual`, if it isn't `canonical` (else 0).
fn noncanonical(actual: u8, canonical: u8) -> u8 {
    if actual == canonical { 0 } else { actual }
}

#[allow(clippy::cast_possible_truncation)] // (A LEB128's: at most 10.)
fn width(n: usize) -> u8 {
    n as u8
}

#[allow(clippy::cast_possible_truncation)] // (At most 10.)
pub(crate) fn unsigned_width(v: u64) -> u8 {
    leb128::unsigned_len(v) as u8
}

#[allow(clippy::cast_possible_truncation)] // (At most 10.)
pub(crate) fn signed_width(v: i64) -> u8 {
    leb128::signed_len(v) as u8
}

/// The width of a value type, canonically: 1 for a number's and a
/// shorthand's; 1 and its heap type's for another reference's.
fn value_width(t: &ValType) -> u8 {
    match t {
        ValType::Ref { nullable, heap } => {
            if *nullable && !matches!(heap, HeapType::Index(_)) {
                1
            } else {
                1 + signed_width(heap.code())
            }
        }
        _ => 1,
    }
}

fn catch_parts(c: &CatchClause) -> (Option<Reference>, u32) {
    match *c {
        CatchClause::Catch { tag, depth } | CatchClause::CatchReference { tag, depth } => {
            (Some(tag), depth)
        }
        CatchClause::CatchAll { depth } | CatchClause::CatchAllReference { depth } => (None, depth),
    }
}

/// A number field a reference may stand for: where it is, its field, and
/// what it holds.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Number {
    pub offset: u32,
    pub field: Field,
    pub value: i64,
}

/// An operand as read from bytes: it, its widths as encoded, and its
/// number field (an index's, a constant's, an offset's), if a reference
/// may stand for it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Slot {
    pub operand: MachineOperand,
    pub widths: [u8; 2],
    pub number: Option<Number>,
}

#[allow(clippy::cast_possible_truncation)] // (An instruction's offsets fit.)
fn offset32(n: usize) -> u32 {
    n as u32
}

/// Reads `bytes` (an instruction of `opcode`, whole) operand by operand,
/// each to `f`; returns its vector's count's width and value, if it has
/// one.
pub(crate) fn read(opcode: Opcode, bytes: &[u8], mut f: impl FnMut(Slot)) -> Option<(u8, u32)> {
    let mut c = Cursor::after_opcode(bytes);
    let kind = opcode.kind();
    // An unsigned 32-bit LEB128: its value, width, and field.
    let leb = |c: &mut Cursor<'_>| {
        let start = c.at;
        let v = c.u32();
        let w = width(c.at - start);
        let n = Number {
            offset: offset32(start),
            field: Field::Unsigned32 { width: w },
            value: i64::from(v),
        };
        (v, w, n)
    };
    let index = |c: &mut Cursor<'_>, second: bool, f: &mut dyn FnMut(Slot)| {
        let (v, w, n) = leb(c);
        let referent = crate::code::index_referent(opcode, second, v)
            .unwrap_or(Referent::Type(turbonop_isa::TypeIndex(v)));
        f(Slot {
            operand: MachineOperand::Reference(Reference::index(referent)),
            widths: [w, 0],
            number: Some(n),
        });
    };
    let depth = |c: &mut Cursor<'_>, f: &mut dyn FnMut(Slot)| {
        let (v, w, _) = leb(c);
        f(Slot {
            operand: MachineOperand::Depth(v),
            widths: [w, 0],
            number: None,
        });
    };
    let plain = |operand, w: usize| Slot {
        operand,
        widths: [width(w), 0],
        number: None,
    };
    let block = |c: &mut Cursor<'_>| {
        let start = c.at;
        let b = c.block_type();
        plain(MachineOperand::Block(b), c.at - start)
    };
    let value = |c: &mut Cursor<'_>| {
        let start = c.at;
        let t = c.val_type();
        plain(MachineOperand::Value(t), c.at - start)
    };
    let heap = |c: &mut Cursor<'_>| {
        let start = c.at;
        let h = c.heap_type();
        (h, c.at - start)
    };
    let mut count = None;
    match kind {
        Kind::None | Kind::Fence => {}
        Kind::Block => f(block(&mut c)),
        Kind::Label => depth(&mut c, &mut f),
        Kind::Func
        | Kind::Type
        | Kind::Tag
        | Kind::Local
        | Kind::Global
        | Kind::Table
        | Kind::Memory
        | Kind::Data
        | Kind::Elem => index(&mut c, false, &mut f),
        Kind::CallIndirect
        | Kind::MemoryInit
        | Kind::MemoryCopy
        | Kind::TableCopy
        | Kind::TableInit
        | Kind::TypeField
        | Kind::TypeType
        | Kind::TypeData
        | Kind::TypeElem => {
            index(&mut c, false, &mut f);
            index(&mut c, true, &mut f);
        }
        Kind::TypeN => {
            index(&mut c, false, &mut f);
            let (v, w, _) = leb(&mut c);
            f(plain(
                MachineOperand::Immediate(i64::from(v)),
                usize::from(w),
            ));
        }
        Kind::BrTable => {
            let (n, w, _) = leb(&mut c);
            count = Some((w, n));
            for _ in 0..=n {
                if c.is_at_end() {
                    break;
                }
                depth(&mut c, &mut f);
            }
        }
        Kind::SelectT => {
            let (n, w, _) = leb(&mut c);
            count = Some((w, n));
            for _ in 0..n {
                if c.is_at_end() {
                    break;
                }
                f(value(&mut c));
            }
        }
        Kind::TryTable => {
            f(block(&mut c));
            let (n, w, _) = leb(&mut c);
            count = Some((w, n));
            for _ in 0..n {
                if c.is_at_end() {
                    break;
                }
                let k = c.byte();
                let (tag, tag_width, number) = if k < 2 {
                    let (v, w, n) = leb(&mut c);
                    let r = Reference::index(Referent::Tag(turbonop_isa::TagIndex(v)));
                    (Some(r), w, Some(n))
                } else {
                    (None, 0, None)
                };
                let (d, dw, _) = leb(&mut c);
                let clause = match (k, tag) {
                    (0, Some(tag)) => CatchClause::Catch { tag, depth: d },
                    (1, Some(tag)) => CatchClause::CatchReference { tag, depth: d },
                    (2, _) => CatchClause::CatchAll { depth: d },
                    _ => CatchClause::CatchAllReference { depth: d },
                };
                f(Slot {
                    operand: MachineOperand::Catch(clause),
                    widths: [tag_width, dw],
                    number,
                });
            }
        }
        Kind::MemArg | Kind::MemArgLane => {
            let (flags, w, _) = leb(&mut c);
            f(plain(
                MachineOperand::Alignment(flags & !0x40),
                usize::from(w),
            ));
            if flags & 0x40 == 0 {
                let memory = Reference::index(Referent::Memory(MemoryIndex(0)));
                f(plain(MachineOperand::Reference(memory), 0));
            } else {
                let (v, w, n) = leb(&mut c);
                let memory = Reference::index(Referent::Memory(MemoryIndex(v)));
                f(Slot {
                    operand: MachineOperand::Reference(memory),
                    widths: [w, 0],
                    number: Some(n),
                });
            }
            let start = c.at;
            let offset = c.unsigned(64);
            let w = width(c.at - start);
            f(Slot {
                operand: MachineOperand::Offset(offset),
                widths: [w, 0],
                number: Some(Number {
                    offset: offset32(start),
                    field: Field::Unsigned64 { width: w },
                    value: offset.cast_signed(),
                }),
            });
            if kind == Kind::MemArgLane {
                f(plain(MachineOperand::Lane(c.byte()), 1));
            }
        }
        Kind::Lane => f(plain(MachineOperand::Lane(c.byte()), 1)),
        Kind::I32 | Kind::I64 => {
            let bits = if kind == Kind::I32 { 32 } else { 64 };
            let start = c.at;
            let v = c.signed(bits);
            let w = width(c.at - start);
            let field = if kind == Kind::I32 {
                Field::Signed32 { width: w }
            } else {
                Field::Signed64 { width: w }
            };
            f(Slot {
                operand: MachineOperand::Immediate(v),
                widths: [w, 0],
                number: Some(Number {
                    offset: offset32(start),
                    field,
                    value: v,
                }),
            });
        }
        Kind::F32 => f(plain(
            MachineOperand::Float32(u32::from_le_bytes(c.array())),
            4,
        )),
        Kind::F64 => f(plain(
            MachineOperand::Float64(u64::from_le_bytes(c.array())),
            8,
        )),
        Kind::V128 => f(plain(MachineOperand::Vector(c.array()), 16)),
        Kind::Shuffle => f(plain(MachineOperand::Lanes(c.array()), 16)),
        Kind::HeapType | Kind::NullHeapType => {
            let (h, w) = heap(&mut c);
            f(plain(MachineOperand::Heap(h), w));
        }
        Kind::BrOnCast => {
            let flags = c.byte();
            depth(&mut c, &mut f);
            for nullable in [flags & 1 != 0, flags & 2 != 0] {
                let (h, w) = heap(&mut c);
                let t = ValType::Ref { nullable, heap: h };
                f(plain(MachineOperand::Value(t), w));
            }
        }
    }
    count
}

/// What an operand is, by its place in an opcode's immediates.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Depth,
    /// An index: the first of its instruction's (false) or the second.
    Index(bool),
    /// A memory access's alignment: its memory and offset follow.
    Alignment,
    /// A memory access's memory (written with its alignment).
    Memory,
    /// A memory access's offset (likewise).
    Offset,
    Lane,
    I32,
    I64,
    F32,
    F64,
    Vector,
    Lanes,
    Block,
    Heap,
    Value,
    /// A `br_on_cast`'s types: their heap types, after its flags.
    CastType,
    Count,
    Catch,
}

/// An opcode's operands' roles: fixed ones, then a vector's (any number,
/// at least `least`).
fn roles(kind: Kind) -> (&'static [Role], Option<(Role, usize)>) {
    use Role as R;
    match kind {
        Kind::None | Kind::Fence => (&[], None),
        Kind::Block => (&[R::Block], None),
        Kind::Label => (&[R::Depth], None),
        Kind::BrTable => (&[], Some((R::Depth, 1))),
        Kind::Func
        | Kind::Type
        | Kind::Tag
        | Kind::Local
        | Kind::Global
        | Kind::Table
        | Kind::Memory
        | Kind::Data
        | Kind::Elem => (&[R::Index(false)], None),
        Kind::CallIndirect
        | Kind::MemoryInit
        | Kind::MemoryCopy
        | Kind::TableCopy
        | Kind::TableInit
        | Kind::TypeField
        | Kind::TypeType
        | Kind::TypeData
        | Kind::TypeElem => (&[R::Index(false), R::Index(true)], None),
        Kind::TypeN => (&[R::Index(false), R::Count], None),
        Kind::SelectT => (&[], Some((R::Value, 0))),
        Kind::TryTable => (&[R::Block], Some((R::Catch, 0))),
        Kind::MemArg => (&[R::Alignment, R::Memory, R::Offset], None),
        Kind::MemArgLane => (&[R::Alignment, R::Memory, R::Offset, R::Lane], None),
        Kind::Lane => (&[R::Lane], None),
        Kind::I32 => (&[R::I32], None),
        Kind::I64 => (&[R::I64], None),
        Kind::F32 => (&[R::F32], None),
        Kind::F64 => (&[R::F64], None),
        Kind::V128 => (&[R::Vector], None),
        Kind::Shuffle => (&[R::Lanes], None),
        Kind::HeapType | Kind::NullHeapType => (&[R::Heap], None),
        Kind::BrOnCast => (&[R::Depth, R::CastType, R::CastType], None),
    }
}

/// Operand `k`'s role in an instruction of `kind`.
fn role(kind: Kind, k: usize) -> Option<Role> {
    let (fixed, vector) = roles(kind);
    fixed.get(k).copied().or(vector.map(|v| v.0))
}

/// An operand's canonical widths (see [`Encoding::width`]), as operand of
/// `role`; `held`: the field of the reference held for it, if one.
fn canonical_widths(role: Option<Role>, o: &MachineOperand, held: Option<Field>) -> [u8; 2] {
    let padded = held.map(Field::padded);
    let own = |r: &Reference| unsigned_width(u64::from(r.referent.number().unwrap_or(0)));
    match (role, o) {
        (_, MachineOperand::Depth(d)) => [unsigned_width(u64::from(*d)), 0],
        (Some(Role::Memory), MachineOperand::Reference(r)) => match padded {
            Some(w) => [w, 0],
            // (Memory 0 isn't written.)
            None if r.referent.number() == Some(0) => [0, 0],
            None => [own(r), 0],
        },
        (_, MachineOperand::Reference(r)) => [padded.unwrap_or_else(|| own(r)), 0],
        (Some(Role::Count), MachineOperand::Immediate(v)) => [unsigned_width(v.cast_unsigned()), 0],
        (_, MachineOperand::Immediate(v)) => [signed_width(*v), 0],
        (_, MachineOperand::Offset(v)) => [unsigned_width(*v), 0],
        (_, MachineOperand::Alignment(a)) => [unsigned_width(u64::from(*a)), 0],
        (_, MachineOperand::Block(BlockType::Empty)) => [1, 0],
        (Some(Role::CastType), MachineOperand::Value(ValType::Ref { heap, .. })) => {
            [signed_width(heap.code()), 0]
        }
        (_, MachineOperand::Block(BlockType::Value(t)) | MachineOperand::Value(t)) => {
            [value_width(t), 0]
        }
        (_, MachineOperand::Block(BlockType::Index(i))) => [signed_width(i64::from(*i)), 0],
        (_, MachineOperand::Heap(h)) => [signed_width(h.code()), 0],
        (_, MachineOperand::Catch(c)) => {
            let (tag, depth) = catch_parts(c);
            let tag = match (padded, tag) {
                (Some(w), _) => w,
                (None, Some(t)) => own(&t),
                (None, None) => 0,
            };
            [tag, unsigned_width(u64::from(depth))]
        }
        (_, MachineOperand::Lane(_)) => [1, 0],
        (_, MachineOperand::Float32(_)) => [4, 0],
        (_, MachineOperand::Float64(_)) => [8, 0],
        (_, MachineOperand::Vector(_) | MachineOperand::Lanes(_)) => [16, 0],
    }
}

/// Bytes being written: inline, until they don't fit.
struct Out {
    inline: [u8; MAX_LENGTH],
    len: usize,
    spilled: Vec<u8>,
}

impl Out {
    fn new() -> Self {
        Out {
            inline: [0; MAX_LENGTH],
            len: 0,
            spilled: Vec::new(),
        }
    }

    fn push(&mut self, b: u8) {
        if self.len < MAX_LENGTH && self.spilled.is_empty() {
            self.inline[self.len] = b;
        } else {
            if self.spilled.is_empty() {
                self.spilled.extend_from_slice(&self.inline[..self.len]);
            }
            self.spilled.push(b);
        }
        self.len += 1;
    }

    fn extend(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.push(b);
        }
    }

    fn as_slice(&self) -> &[u8] {
        if self.spilled.is_empty() {
            &self.inline[..self.len]
        } else {
            &self.spilled
        }
    }

    fn unsigned(&mut self, mut v: u64, width: u8) {
        for i in 0..width {
            #[allow(clippy::cast_possible_truncation)] // Seven bits.
            let b = (v & 0x7F) as u8;
            v >>= 7;
            self.push(if i + 1 < width { b | 0x80 } else { b });
        }
    }

    fn signed(&mut self, mut v: i64, width: u8) {
        for i in 0..width {
            #[allow(clippy::cast_possible_truncation)] // Seven bits.
            let b = (v & 0x7F) as u8;
            v >>= 7;
            self.push(if i + 1 < width { b | 0x80 } else { b });
        }
    }
}

/// `preferred`, if it is a width a value of `least` bytes may take (at
/// most `most`), else `least`.
fn choose(preferred: u8, least: u8, most: u8) -> u8 {
    if preferred >= least && preferred <= most {
        preferred
    } else {
        least
    }
}

/// Whether `r` is the index `expected` (the referent of its number there),
/// as it is: its own number, nothing more.
fn is_own(r: &Reference, expected: Option<Referent>) -> bool {
    r.relation == Relation::Index
        && r.addend == 0
        && r.part == Part::Whole
        && r.certainty == Certainty::Certain
        && expected == Some(r.referent)
}

/// What is being built: its bytes, and its held references.
struct Builder {
    out: Out,
    held: Vec<Held>,
}

impl Builder {
    /// Holds `reference` for a field of `field`, written 0.
    fn hold(&mut self, reference: Reference, field: Field, operand: u32) {
        self.held.push(Held {
            reference,
            offset: offset32(self.out.len),
            operand,
            field,
        });
        match field {
            Field::Unsigned32 { width } | Field::Unsigned64 { width } => {
                self.out.unsigned(0, width);
            }
            Field::Signed32 { width } | Field::Signed64 { width } => self.out.signed(0, width),
        }
    }

    /// Writes an index, `expected` the referent its number would be
    /// there (by space); or holds its reference.
    fn index(
        &mut self,
        r: Reference,
        expected: impl Fn(u32) -> Option<Referent>,
        preferred: u8,
        operand: u32,
    ) -> Result<(), EncodeError> {
        let expected = r.referent.number().and_then(expected);
        if r.referent.number().is_some() && expected != Some(r.referent) {
            // An index of another space.
            return Err(EncodeError::InvalidOperands);
        }
        if is_own(&r, expected) {
            let v = u64::from(r.referent.number().unwrap_or(0));
            self.out
                .unsigned(v, choose(preferred, unsigned_width(v), 5));
        } else {
            let field = Field::Unsigned32 { width: 0 }.with_preferred(preferred);
            self.hold(r, field, operand);
        }
        Ok(())
    }

    /// Writes a value type, `preferred` its width.
    fn value(&mut self, t: &ValType, preferred: u8) {
        let out = &mut self.out;
        match *t {
            ValType::I32 => out.push(0x7F),
            ValType::I64 => out.push(0x7E),
            ValType::F32 => out.push(0x7D),
            ValType::F64 => out.push(0x7C),
            ValType::V128 => out.push(0x7B),
            ValType::Ref { nullable, heap } => {
                let code = heap.code();
                let short = nullable && !matches!(heap, HeapType::Index(_));
                if short && preferred <= 1 {
                    // (An abstract heap type's code is one byte.)
                    #[allow(clippy::cast_possible_truncation)]
                    out.push((code & 0x7F) as u8);
                } else {
                    out.push(if nullable { 0x63 } else { 0x64 });
                    let least = signed_width(code);
                    out.signed(code, choose(preferred.saturating_sub(1), least, 5));
                }
            }
        }
    }

    /// Writes a memory argument: alignment `a`, then `memory` (written
    /// only where it isn't 0, or is preferred so), then `offset`; `widths`
    /// each's preferred; `k` the alignment's operand.
    fn memory_argument(
        &mut self,
        a: u32,
        memory: Option<MachineOperand>,
        offset: Option<MachineOperand>,
        widths: [u8; 3],
        k: u32,
    ) -> Result<(), EncodeError> {
        let invalid = EncodeError::InvalidOperands;
        if a >= 64 {
            return Err(EncodeError::OutOfRange {
                operand: u8::try_from(k).unwrap_or(u8::MAX),
            });
        }
        let Some(MachineOperand::Reference(memory)) = memory else {
            return Err(invalid);
        };
        let space = |n| Some(Referent::Memory(MemoryIndex(n)));
        let expected = memory.referent.number().and_then(space);
        if memory.referent.number().is_some() && expected != Some(memory.referent) {
            return Err(invalid);
        }
        let own = is_own(&memory, expected);
        let number = memory.referent.number().unwrap_or(0);
        let explicit = !own || number != 0 || widths[1] != 0;
        let flags = u64::from(a | if explicit { 0x40 } else { 0 });
        self.out
            .unsigned(flags, choose(widths[0], unsigned_width(flags), 5));
        if explicit {
            self.index(memory, space, widths[1], k + 1)?;
        }
        match offset {
            Some(MachineOperand::Offset(v)) => {
                self.out
                    .unsigned(v, choose(widths[2], unsigned_width(v), 10));
            }
            Some(MachineOperand::Reference(r)) => {
                let field = Field::Unsigned64 { width: 0 }.with_preferred(widths[2]);
                self.hold(r, field, k + 2);
            }
            _ => return Err(invalid),
        }
        Ok(())
    }
}

/// Builds the machine instruction of `opcode` with `operands`, encoded as
/// `encoding` prefers.
pub(crate) fn build(
    opcode: Opcode,
    operands: &[MachineOperand],
    encoding: &Encoding,
) -> Result<MachineInstruction, EncodeError> {
    let kind = opcode.kind();
    let (fixed, vector) = roles(kind);
    let n = operands.len();
    let fits = match vector {
        None => n == fixed.len(),
        Some((_, least)) => n >= fixed.len() + least,
    };
    let invalid = EncodeError::InvalidOperands;
    if !fits {
        return Err(invalid);
    }
    let mut b = Builder {
        out: Out::new(),
        held: Vec::new(),
    };
    // The opcode.
    let prefix = opcode.prefix();
    if prefix == 0 {
        #[allow(clippy::cast_possible_truncation)] // (A byte's opcode.)
        b.out.push(opcode.code() as u8);
    } else {
        b.out.push(prefix);
        let code = u64::from(opcode.code());
        b.out
            .unsigned(code, choose(encoding.opcode, unsigned_width(code), 5));
    }
    if kind == Kind::Fence {
        // Its reserved byte.
        b.out.push(0);
    }
    if kind == Kind::BrOnCast {
        // Its flags: its types' nullability.
        let nullable = |o: Option<&MachineOperand>| match o {
            Some(MachineOperand::Value(ValType::Ref { nullable, .. })) => Ok(*nullable),
            _ => Err(invalid),
        };
        let flags =
            u8::from(nullable(operands.get(1))?) | (u8::from(nullable(operands.get(2))?) << 1);
        b.out.push(flags);
    }
    // A vector's count goes before its first item (`try_table`'s after
    // its block type).
    let count_at = vector.map(|_| fixed.len());
    let mut head = 0;
    let mut count = |b: &mut Builder, k: usize| -> Result<(), EncodeError> {
        let items = n - k - usize::from(kind == Kind::BrTable);
        let items = u64::try_from(items)
            .ok()
            .filter(|&c| c <= u64::from(u32::MAX))
            .ok_or(invalid)?;
        b.out
            .unsigned(items, choose(encoding.count, unsigned_width(items), 5));
        head = b.out.len;
        Ok(())
    };
    for (k, o) in operands.iter().enumerate() {
        if count_at == Some(k) {
            count(&mut b, k)?;
        }
        let role = role(kind, k).ok_or(invalid)?;
        let [w0, w1] = encoding.width(k);
        let operand = u32::try_from(k).map_err(|_| invalid)?;
        let out_of_range = EncodeError::OutOfRange {
            operand: u8::try_from(k).unwrap_or(u8::MAX),
        };
        match (role, *o) {
            (Role::Depth, MachineOperand::Depth(d)) => {
                let d = u64::from(d);
                b.out.unsigned(d, choose(w0, unsigned_width(d), 5));
            }
            (Role::Index(second), MachineOperand::Reference(r)) => {
                let space = |n| crate::code::index_referent(opcode, second, n);
                b.index(r, space, w0, operand)?;
            }
            (Role::Alignment, MachineOperand::Alignment(a)) => {
                let memory = operands.get(k + 1).copied();
                let offset = operands.get(k + 2).copied();
                let widths = [w0, encoding.width(k + 1)[0], encoding.width(k + 2)[0]];
                b.memory_argument(a, memory, offset, widths, operand)?;
            }
            // (Written with the alignment before them.)
            (Role::Memory | Role::Offset, _) => {}
            (Role::Lane, MachineOperand::Lane(l)) => b.out.push(l),
            (Role::I32, MachineOperand::Immediate(v)) => {
                if i32::try_from(v).is_err() {
                    return Err(out_of_range);
                }
                b.out.signed(v, choose(w0, signed_width(v), 5));
            }
            (Role::I64, MachineOperand::Immediate(v)) => {
                b.out.signed(v, choose(w0, signed_width(v), 10));
            }
            (Role::I32, MachineOperand::Reference(r)) => {
                let field = Field::Signed32 { width: 0 }.with_preferred(w0);
                b.hold(r, field, operand);
            }
            (Role::I64, MachineOperand::Reference(r)) => {
                let field = Field::Signed64 { width: 0 }.with_preferred(w0);
                b.hold(r, field, operand);
            }
            (Role::F32, MachineOperand::Float32(v)) => b.out.extend(&v.to_le_bytes()),
            (Role::F64, MachineOperand::Float64(v)) => b.out.extend(&v.to_le_bytes()),
            (Role::Vector, MachineOperand::Vector(v)) | (Role::Lanes, MachineOperand::Lanes(v)) => {
                b.out.extend(&v);
            }
            (Role::Block, MachineOperand::Block(t)) => match t {
                BlockType::Empty => b.out.push(0x40),
                BlockType::Value(t) => b.value(&t, w0),
                BlockType::Index(i) => {
                    let v = i64::from(i);
                    b.out.signed(v, choose(w0, signed_width(v), 5));
                }
            },
            (Role::Heap, MachineOperand::Heap(h)) => {
                let v = h.code();
                b.out.signed(v, choose(w0, signed_width(v), 5));
            }
            (Role::Value, MachineOperand::Value(t)) => b.value(&t, w0),
            (Role::CastType, MachineOperand::Value(ValType::Ref { heap, .. })) => {
                let v = heap.code();
                b.out.signed(v, choose(w0, signed_width(v), 5));
            }
            (Role::Count, MachineOperand::Immediate(v)) => {
                let v = u64::try_from(v)
                    .ok()
                    .filter(|&v| v <= u64::from(u32::MAX))
                    .ok_or(out_of_range)?;
                b.out.unsigned(v, choose(w0, unsigned_width(v), 5));
            }
            (Role::Catch, MachineOperand::Catch(c)) => {
                let (code, tag, depth) = match c {
                    CatchClause::Catch { tag, depth } => (0, Some(tag), depth),
                    CatchClause::CatchReference { tag, depth } => (1, Some(tag), depth),
                    CatchClause::CatchAll { depth } => (2, None, depth),
                    CatchClause::CatchAllReference { depth } => (3, None, depth),
                };
                b.out.push(code);
                if let Some(tag) = tag {
                    let space = |n| Some(Referent::Tag(turbonop_isa::TagIndex(n)));
                    b.index(tag, space, w0, operand)?;
                }
                let d = u64::from(depth);
                b.out.unsigned(d, choose(w1, unsigned_width(d), 5));
            }
            _ => return Err(invalid),
        }
    }
    if let Some(at) = count_at
        && at == n
    {
        count(&mut b, n)?;
    }
    finish(opcode, &b, head)
}

/// The machine instruction of `opcode` that `b` built, `head` its head's
/// length if it's long.
fn finish(opcode: Opcode, b: &Builder, head: usize) -> Result<MachineInstruction, EncodeError> {
    let length = u32::try_from(b.out.len).map_err(|_| EncodeError::InvalidOperands)?;
    let all = b.out.as_slice();
    let long = all.len() > MAX_LENGTH;
    let held_bytes = if long { &all[..head] } else { all };
    let instruction = EncodedInstruction::new(opcode, held_bytes, length);
    let mut m = MachineInstruction {
        reference: None,
        instruction,
        field: Field::Unsigned32 { width: 0 },
        offset: 0,
        operand: 0,
        rest: None,
    };
    let mut rest = Rest::default();
    if long {
        rest.bytes = all.into();
    }
    let mut held = b.held.iter().copied();
    if !long && let Some(first) = held.next() {
        m.reference = Some(first.reference);
        m.field = first.field;
        // (In a whole instruction's bytes, of its few operands.)
        m.offset = u8::try_from(first.offset).unwrap_or(u8::MAX);
        m.operand = u8::try_from(first.operand).unwrap_or(u8::MAX);
    }
    rest.held = held.collect();
    if long || !rest.held.is_empty() {
        m.rest = Some(Box::new(rest));
    }
    Ok(m)
}
