//! Function bodies: their locals, their instructions decoded, and each
//! instruction as text (the WebAssembly text format's plain form:
//! `i32.load offset=16`, `br_table 0 1 2`, `f32.const 1.5`).
//!
//! An [`EncodedInstruction`] is a small `Copy` value holding its bytes
//! (all of them, for an instruction of at most [`MAX_LENGTH`] bytes;
//! its head, for a longer one: see [`EncodedInstruction::bytes`]); its
//! immediates ([`Imm`]) are read from its bytes when asked.
//!
//! Decoding is bounded by the bytes given: malformed or truncated code
//! gives an error at the offending instruction, never a panic, and
//! nothing is allocated, for a count or otherwise.

use core::fmt;

use turbonop_core::leb128::{self, DecodeError};
use turbonop_core::{Error, ErrorKind, Result};
use turbonop_isa::{
    DataSegmentIndex, ElementSegmentIndex, FieldIndex, FunctionIndex, GlobalIndex, LocalIndex,
    MemoryIndex, Names, Naming, Referent, TableIndex, TagIndex, TokenKind, TokenSink, TypeIndex,
    Unnamed,
};

use crate::ops::{self, Kind, Op, Opcode};

/// A heap type: abstract, or a type index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HeapType {
    /// `func`.
    Func,
    /// `extern`.
    Extern,
    /// `any`.
    Any,
    /// `eq`.
    Eq,
    /// `i31`.
    I31,
    /// `struct`.
    Struct,
    /// `array`.
    Array,
    /// `exn`.
    Exn,
    /// `none`.
    None,
    /// `noextern`.
    NoExtern,
    /// `nofunc`.
    NoFunc,
    /// `noexn`.
    NoExn,
    /// A type in the type section, by index.
    Index(u32),
}

impl HeapType {
    /// The s33 it encodes as: an abstract heap type's code (`func`'s is
    /// -16), or a type's index.
    pub fn code(self) -> i64 {
        match self {
            HeapType::Func => -16,
            HeapType::Extern => -17,
            HeapType::Any => -18,
            HeapType::Eq => -19,
            HeapType::I31 => -20,
            HeapType::Struct => -21,
            HeapType::Array => -22,
            HeapType::Exn => -23,
            HeapType::None => -15,
            HeapType::NoExtern => -14,
            HeapType::NoFunc => -13,
            HeapType::NoExn => -12,
            HeapType::Index(i) => i64::from(i),
        }
    }

    /// The heap type an s33 is, if one.
    pub fn from_code(code: i64) -> Option<HeapType> {
        Some(match code {
            -16 => HeapType::Func,
            -17 => HeapType::Extern,
            -18 => HeapType::Any,
            -19 => HeapType::Eq,
            -20 => HeapType::I31,
            -21 => HeapType::Struct,
            -22 => HeapType::Array,
            -23 => HeapType::Exn,
            -15 => HeapType::None,
            -14 => HeapType::NoExtern,
            -13 => HeapType::NoFunc,
            -12 => HeapType::NoExn,
            c => HeapType::Index(u32::try_from(c).ok()?),
        })
    }
}

/// A value type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ValType {
    /// `i32`.
    I32,
    /// `i64`.
    I64,
    /// `f32`.
    F32,
    /// `f64`.
    F64,
    /// `v128`.
    V128,
    /// A reference type.
    Ref {
        /// Whether it may be null.
        nullable: bool,
        /// What it refers to.
        heap: HeapType,
    },
}

/// A block's type: no values, one, or a function type's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BlockType {
    /// No result.
    Empty,
    /// One result.
    Value(ValType),
    /// A function type, by index.
    Index(u32),
}

/// A memory access's alignment (log2 bytes), memory, and offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MemArg {
    /// The alignment, as a power of two.
    pub align: u32,
    /// The memory (0 unless multi-memory).
    pub memory: u32,
    /// The offset.
    pub offset: u64,
}

/// A `try_table` catch clause.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Catch {
    /// `catch`: a tag's exception, to a label.
    Catch {
        /// The tag.
        tag: u32,
        /// The label.
        label: u32,
    },
    /// `catch_ref`: likewise, with the exception's reference.
    CatchRef {
        /// The tag.
        tag: u32,
        /// The label.
        label: u32,
    },
    /// `catch_all`: any exception, to a label.
    CatchAll {
        /// The label.
        label: u32,
    },
    /// `catch_all_ref`: likewise, with its reference.
    CatchAllRef {
        /// The label.
        label: u32,
    },
}

/// An instruction's immediates, read from its bytes. The vectors
/// (`br_table`'s labels, `select`'s types, `try_table`'s catches) are
/// iterators over them.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Imm<'a> {
    /// None.
    None,
    /// A block type (`block`, `loop`, `if`).
    Block(BlockType),
    /// One index (a label, function, local, global, table, memory, tag,
    /// type, data or element segment) or lane.
    Index(u32),
    /// Two: (type, table) of `call_indirect`, (data, memory) of
    /// `memory.init`, (destination, source) of the copies, (element,
    /// table) of `table.init`, and the GC instructions' pairs.
    Two(u32, u32),
    /// The labels, the default last.
    BrTable(Labels<'a>),
    /// `select`'s types.
    SelectT(ValTypes<'a>),
    /// `try_table`'s type and catches.
    TryTable(BlockType, Catches<'a>),
    /// A memory access.
    MemArg(MemArg),
    /// A memory access and a lane.
    MemArgLane(MemArg, u8),
    /// An `i32` constant.
    I32(i32),
    /// An `i64` constant.
    I64(i64),
    /// A float's bits.
    F32(u32),
    /// An `f64` constant's bits.
    F64(u64),
    /// A `v128` constant.
    V128([u8; 16]),
    /// `i8x16.shuffle`'s lanes.
    Shuffle([u8; 16]),
    /// A heap type.
    Heap(HeapType),
    /// A reference type (`ref.test`, `ref.cast`).
    Ref(ValType),
    /// `br_on_cast` and `br_on_cast_fail`.
    BrOnCast {
        /// The label.
        label: u32,
        /// The type cast from.
        from: ValType,
        /// The type cast to.
        to: ValType,
    },
}

/// The most bytes an [`EncodedInstruction`] holds: every instruction but
/// a long vector's (`br_table`'s, `select`'s, `try_table`'s) is held
/// whole (the longest otherwise, a lane load's with every number padded,
/// is 27 bytes).
pub const MAX_LENGTH: usize = 29;

/// A decoded instruction: a small `Copy` value holding its opcode and its
/// bytes (see [`bytes`](Self::bytes)). Its immediates are read from its
/// bytes when asked.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct EncodedInstruction {
    bytes: [u8; MAX_LENGTH],
    held: u8,
    opcode: Opcode,
    length: u32,
}

const _: () = assert!(size_of::<EncodedInstruction>() == 36);

impl fmt::Debug for EncodedInstruction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncodedInstruction")
            .field("opcode", &self.opcode)
            .field("bytes", &format_args!("{:02x?}", self.bytes()))
            .field("length", &self.length)
            .finish()
    }
}

impl EncodedInstruction {
    /// An instruction of opcode `opcode` and `length` bytes in all, whose
    /// bytes (or head, if it has more than [`MAX_LENGTH`]) are `held`.
    pub(crate) fn new(opcode: Opcode, held: &[u8], length: u32) -> Self {
        let mut i = EncodedInstruction {
            bytes: [0; MAX_LENGTH],
            held: 0,
            opcode,
            length,
        };
        let n = held.len().min(MAX_LENGTH);
        i.bytes[..n].copy_from_slice(&held[..n]);
        #[allow(clippy::cast_possible_truncation)] // At most MAX_LENGTH.
        {
            i.held = n as u8;
        }
        i
    }

    /// Its opcode.
    #[inline]
    pub fn opcode(&self) -> Opcode {
        self.opcode
    }

    /// Its opcode's entry in the table.
    #[inline]
    pub fn op(&self) -> &'static Op {
        self.opcode.op()
    }

    /// Its bytes: all of them if it has at most [`MAX_LENGTH`]; if it has
    /// more (a long vector's), its head: its opcode, its block type
    /// (`try_table`'s), and the vector's count, the vector following.
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.held)]
    }

    /// Its whole length in bytes.
    #[inline]
    #[allow(clippy::len_without_is_empty)] // (Never empty.)
    pub fn len(&self) -> usize {
        self.length as usize
    }

    /// Whether [`bytes`](Self::bytes) are all of its bytes.
    #[inline]
    pub fn is_whole(&self) -> bool {
        usize::from(self.held) == self.length as usize
    }

    /// Its immediates, read from its bytes (for one that isn't
    /// [whole](Self::is_whole), its vector cut short: see
    /// [`immediates_in`](Self::immediates_in)).
    #[inline]
    pub fn immediates(&self) -> Imm<'_> {
        immediates(self.opcode, self.bytes())
    }

    /// Its immediates, read from `bytes`: its whole bytes (or the code
    /// from it on).
    #[inline]
    pub fn immediates_in<'a>(&self, bytes: &'a [u8]) -> Imm<'a> {
        immediates(self.opcode, bytes.get(..self.len()).unwrap_or(bytes))
    }

    /// Its text, its immediates read from `bytes` (its whole bytes, or
    /// the code from it on).
    #[inline]
    pub fn text<'a>(&self, bytes: &'a [u8]) -> Text<'a> {
        Text {
            opcode: self.opcode,
            imm: self.immediates_in(bytes),
        }
    }
}

/// A function body's locals: (count, type) groups, and where the code
/// after them starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Locals {
    /// The locals: (count, type) groups.
    pub groups: alloc::vec::Vec<(u32, ValType)>,
    /// Where the code starts, in the body.
    pub code_start: usize,
}

struct Reader<'d> {
    data: &'d [u8],
    pos: usize,
}

impl Reader<'_> {
    fn err(&self, kind: ErrorKind, what: &'static str) -> Error {
        Error::new(kind, self.pos as u64, what)
    }

    #[inline]
    fn u8(&mut self) -> Result<u8> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| self.err(ErrorKind::Truncated, "instruction"))?;
        self.pos += 1;
        Ok(b)
    }

    /// A LEB128 decoder's failure, where this reader reports it: a number
    /// that continues past its last allowed byte fails on the next byte (as
    /// too large, or truncated if there is none).
    #[cold]
    fn leb128_error(&mut self, e: DecodeError) -> Error {
        match e {
            DecodeError::Truncated => self.err(ErrorKind::Truncated, "instruction"),
            DecodeError::TooLong if self.pos >= self.data.len() => {
                self.err(ErrorKind::Truncated, "instruction")
            }
            DecodeError::TooLong => {
                self.pos += 1;
                self.err(ErrorKind::Malformed, "LEB128 integer too large")
            }
            DecodeError::Overflow => self.err(ErrorKind::Malformed, "LEB128 integer too large"),
        }
    }

    /// An unsigned LEB128 of at most `bits` bits, strictly (the last byte's
    /// unused bits zero).
    #[inline]
    fn uleb(&mut self, bits: u32) -> Result<u64> {
        leb128::read_unsigned_bits(self.data, &mut self.pos, bits).map_err(|e| self.leb128_error(e))
    }

    #[inline]
    fn u32(&mut self) -> Result<u32> {
        leb128::read_u32(self.data, &mut self.pos).map_err(|e| self.leb128_error(e))
    }

    /// A signed LEB128 of at most ⌈bits/7⌉ bytes (the last byte's unused
    /// bits are not checked).
    #[inline]
    fn sleb(&mut self, bits: u32) -> Result<i64> {
        leb128::read_signed_bounded(self.data, &mut self.pos, bits.div_ceil(7) as usize)
            .map_err(|e| self.leb128_error(e))
    }

    /// A signed 64-bit LEB128, strictly (the last byte's unused bits
    /// copies of the sign).
    #[inline]
    fn i64(&mut self) -> Result<i64> {
        leb128::read_i64(self.data, &mut self.pos).map_err(|e| self.leb128_error(e))
    }

    #[inline]
    fn skip(&mut self, n: usize) -> Result<()> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.data.len());
        self.pos = end.ok_or_else(|| self.err(ErrorKind::Truncated, "immediate"))?;
        Ok(())
    }

    fn heap_type(&mut self) -> Result<HeapType> {
        let v = self.sleb(33)?;
        match HeapType::from_code(v) {
            Some(h) => Ok(h),
            None if v >= 0 => Err(self.err(ErrorKind::Malformed, "type index")),
            None => Err(self.err(ErrorKind::Malformed, "heap type")),
        }
    }

    /// A value type starting with byte `b` (already read).
    fn val_type_from(&mut self, b: u8) -> Result<ValType> {
        let abstract_ref = |heap| ValType::Ref {
            nullable: true,
            heap,
        };
        Ok(match b {
            0x7F => ValType::I32,
            0x7E => ValType::I64,
            0x7D => ValType::F32,
            0x7C => ValType::F64,
            0x7B => ValType::V128,
            0x70 => abstract_ref(HeapType::Func),
            0x6F => abstract_ref(HeapType::Extern),
            0x6E => abstract_ref(HeapType::Any),
            0x6D => abstract_ref(HeapType::Eq),
            0x6C => abstract_ref(HeapType::I31),
            0x6B => abstract_ref(HeapType::Struct),
            0x6A => abstract_ref(HeapType::Array),
            0x69 => abstract_ref(HeapType::Exn),
            0x71 => abstract_ref(HeapType::None),
            0x72 => abstract_ref(HeapType::NoExtern),
            0x73 => abstract_ref(HeapType::NoFunc),
            0x74 => abstract_ref(HeapType::NoExn),
            0x63 | 0x64 => ValType::Ref {
                nullable: b == 0x63,
                heap: self.heap_type()?,
            },
            _ => return Err(self.err(ErrorKind::Malformed, "value type")),
        })
    }

    fn val_type(&mut self) -> Result<ValType> {
        let b = self.u8()?;
        self.val_type_from(b)
    }

    fn block_type(&mut self) -> Result<BlockType> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| self.err(ErrorKind::Truncated, "block type"))?;
        if b == 0x40 {
            self.pos += 1;
            return Ok(BlockType::Empty);
        }
        // A value type's first byte, as an s33, is negative; a type index
        // isn't.
        if b & 0xC0 == 0x40 {
            self.pos += 1;
            return Ok(BlockType::Value(self.val_type_from(b)?));
        }
        let v = self.sleb(33)?;
        u32::try_from(v)
            .map(BlockType::Index)
            .map_err(|_| self.err(ErrorKind::Malformed, "block type"))
    }

    fn mem_arg(&mut self) -> Result<()> {
        let flags = self.u32()?;
        // Bit 6: a memory index follows (multiple memories).
        if flags & 0x40 != 0 {
            self.u32()?;
        }
        if flags & !0x40 >= 64 {
            return Err(self.err(ErrorKind::Malformed, "alignment"));
        }
        self.uleb(64)?;
        Ok(())
    }

    fn catch(&mut self) -> Result<()> {
        match self.u8()? {
            0 | 1 => {
                self.u32()?;
                self.u32()?;
            }
            2 | 3 => {
                self.u32()?;
            }
            _ => return Err(self.err(ErrorKind::Malformed, "catch clause")),
        }
        Ok(())
    }
}

/// The locals of a function body (a code section entry's contents, after
/// its size).
pub fn locals(body: &[u8]) -> Result<Locals> {
    let mut r = Reader { data: body, pos: 0 };
    let n = r.u32()?;
    let mut groups = alloc::vec::Vec::new();
    for _ in 0..n {
        groups.push((r.u32()?, r.val_type()?));
    }
    Ok(Locals {
        groups,
        code_start: r.pos,
    })
}

/// Decodes the instruction at the start of `code`.
pub fn decode(code: &[u8]) -> Result<EncodedInstruction> {
    let mut r = Reader { data: code, pos: 0 };
    let first = r.u8()?;
    let opcode = if ops::is_prefix(first) {
        let code = r.u32()?;
        Opcode::new(first, code)
    } else {
        Opcode::new(0, u32::from(first))
    };
    let opcode = opcode.ok_or_else(|| Error::new(ErrorKind::Malformed, 0, "unknown opcode"))?;
    // Where a long vector's head ends: after its count.
    let mut head = 0;
    match opcode.kind() {
        Kind::None => {}
        Kind::Block => {
            r.block_type()?;
        }
        Kind::Label
        | Kind::Func
        | Kind::Type
        | Kind::Tag
        | Kind::Local
        | Kind::Global
        | Kind::Table
        | Kind::Memory
        | Kind::Data
        | Kind::Elem => {
            r.u32()?;
        }
        Kind::Lane => r.skip(1)?,
        Kind::CallIndirect
        | Kind::MemoryInit
        | Kind::MemoryCopy
        | Kind::TableCopy
        | Kind::TableInit
        | Kind::TypeField
        | Kind::TypeType
        | Kind::TypeData
        | Kind::TypeElem
        | Kind::TypeN => {
            r.u32()?;
            r.u32()?;
        }
        Kind::BrTable => {
            let n = r.u32()?;
            head = r.pos;
            for _ in 0..n {
                r.u32()?;
            }
            r.u32()?;
        }
        Kind::SelectT => {
            let n = r.u32()?;
            head = r.pos;
            for _ in 0..n {
                r.val_type()?;
            }
        }
        Kind::TryTable => {
            r.block_type()?;
            let n = r.u32()?;
            head = r.pos;
            for _ in 0..n {
                r.catch()?;
            }
        }
        Kind::MemArg => r.mem_arg()?,
        Kind::MemArgLane => {
            r.mem_arg()?;
            r.skip(1)?;
        }
        Kind::I32 => {
            let v = r.sleb(32)?;
            if i32::try_from(v).is_err() {
                return Err(r.err(ErrorKind::Malformed, "i32 constant"));
            }
        }
        Kind::I64 => {
            r.i64()?;
        }
        Kind::F32 => r.skip(4)?,
        Kind::F64 => r.skip(8)?,
        Kind::V128 | Kind::Shuffle => r.skip(16)?,
        Kind::HeapType | Kind::NullHeapType => {
            r.heap_type()?;
        }
        Kind::Fence => {
            if r.u8()? != 0 {
                return Err(r.err(ErrorKind::Malformed, "atomic.fence"));
            }
        }
        Kind::BrOnCast => {
            if r.u8()? > 3 {
                return Err(r.err(ErrorKind::Malformed, "br_on_cast flags"));
            }
            r.u32()?;
            r.heap_type()?;
            r.heap_type()?;
        }
    }
    let length = r.pos;
    let held = if length <= MAX_LENGTH { length } else { head };
    let length = u32::try_from(length)
        .map_err(|_| Error::new(ErrorKind::Malformed, 0, "instruction too long"))?;
    Ok(EncodedInstruction::new(opcode, &code[..held], length))
}

/// The instructions of `code` (from a body's `code_start`), each with its
/// offset in `code`; an error ends them.
pub fn instructions(code: &[u8]) -> impl Iterator<Item = (usize, Result<EncodedInstruction>)> + '_ {
    let mut pos = 0;
    let mut failed = false;
    core::iter::from_fn(move || {
        if failed || pos >= code.len() {
            return None;
        }
        let at = pos;
        match decode(&code[pos..]) {
            Ok(i) => {
                pos += i.len();
                Some((at, Ok(i)))
            }
            Err(e) => {
                failed = true;
                // (The error's offset is within the instruction.)
                Some((
                    at,
                    Err(Error::new(
                        e.kind,
                        (at as u64).saturating_add(e.offset),
                        e.what,
                    )),
                ))
            }
        }
    })
}

/// Reads immediates from bytes that decoded: it never fails, but where
/// they're cut short each read gives 0, and a vector ends.
#[derive(Clone, Debug)]
pub(crate) struct Cursor<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) at: usize,
}

impl<'a> Cursor<'a> {
    /// Past an opcode (and its prefix) at the start of `bytes`.
    pub(crate) fn after_opcode(bytes: &'a [u8]) -> Self {
        let mut c = Cursor { bytes, at: 0 };
        if ops::is_prefix(c.byte()) {
            c.u32();
        }
        c
    }

    pub(crate) fn is_at_end(&self) -> bool {
        self.at >= self.bytes.len()
    }

    pub(crate) fn byte(&mut self) -> u8 {
        let b = self.bytes.get(self.at).copied().unwrap_or(0);
        self.at += 1;
        b
    }

    pub(crate) fn unsigned(&mut self, bits: u32) -> u64 {
        leb128::read_unsigned_bits(self.bytes, &mut self.at, bits).unwrap_or(0)
    }

    pub(crate) fn u32(&mut self) -> u32 {
        u32::try_from(self.unsigned(32)).unwrap_or(0)
    }

    pub(crate) fn signed(&mut self, bits: u32) -> i64 {
        leb128::read_signed_bounded(self.bytes, &mut self.at, bits.div_ceil(7) as usize)
            .unwrap_or(0)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        if let Some(b) = self.bytes.get(self.at..self.at.saturating_add(N)) {
            out.copy_from_slice(b);
        }
        self.at = self.at.saturating_add(N);
        out
    }

    pub(crate) fn heap_type(&mut self) -> HeapType {
        HeapType::from_code(self.signed(33)).unwrap_or(HeapType::Index(0))
    }

    pub(crate) fn val_type(&mut self) -> ValType {
        let b = self.byte();
        let mut r = Reader {
            data: self.bytes,
            pos: self.at,
        };
        let t = r.val_type_from(b).unwrap_or(ValType::I32);
        self.at = r.pos;
        t
    }

    pub(crate) fn block_type(&mut self) -> BlockType {
        let mut r = Reader {
            data: self.bytes,
            pos: self.at,
        };
        let t = r.block_type().unwrap_or(BlockType::Empty);
        self.at = r.pos.max(self.at + 1);
        t
    }

    pub(crate) fn mem_arg(&mut self) -> MemArg {
        let flags = self.u32();
        let memory = if flags & 0x40 != 0 { self.u32() } else { 0 };
        MemArg {
            align: flags & !0x40,
            memory,
            offset: self.unsigned(64),
        }
    }

    pub(crate) fn catch(&mut self) -> Catch {
        match self.byte() {
            0 => Catch::Catch {
                tag: self.u32(),
                label: self.u32(),
            },
            1 => Catch::CatchRef {
                tag: self.u32(),
                label: self.u32(),
            },
            2 => Catch::CatchAll { label: self.u32() },
            _ => Catch::CatchAllRef { label: self.u32() },
        }
    }
}

/// `br_table`'s labels, the default last.
#[derive(Clone, Debug)]
pub struct Labels<'a> {
    cursor: Cursor<'a>,
    left: u64,
}

impl Iterator for Labels<'_> {
    type Item = u32;

    #[inline]
    fn next(&mut self) -> Option<u32> {
        if self.left == 0 || self.cursor.is_at_end() {
            return None;
        }
        self.left -= 1;
        Some(self.cursor.u32())
    }
}

/// `select`'s types.
#[derive(Clone, Debug)]
pub struct ValTypes<'a> {
    cursor: Cursor<'a>,
    left: u32,
}

impl Iterator for ValTypes<'_> {
    type Item = ValType;

    fn next(&mut self) -> Option<ValType> {
        if self.left == 0 || self.cursor.is_at_end() {
            return None;
        }
        self.left -= 1;
        Some(self.cursor.val_type())
    }
}

/// `try_table`'s catch clauses.
#[derive(Clone, Debug)]
pub struct Catches<'a> {
    cursor: Cursor<'a>,
    left: u32,
}

impl Iterator for Catches<'_> {
    type Item = Catch;

    fn next(&mut self) -> Option<Catch> {
        if self.left == 0 || self.cursor.is_at_end() {
            return None;
        }
        self.left -= 1;
        Some(self.cursor.catch())
    }
}

/// The immediates of an instruction of `opcode` whose bytes are `bytes`.
fn immediates(opcode: Opcode, bytes: &[u8]) -> Imm<'_> {
    let mut c = Cursor::after_opcode(bytes);
    let ref_of = |nullable, heap| ValType::Ref { nullable, heap };
    match opcode.kind() {
        Kind::None | Kind::Fence => Imm::None,
        Kind::Block => Imm::Block(c.block_type()),
        Kind::Label
        | Kind::Func
        | Kind::Type
        | Kind::Tag
        | Kind::Local
        | Kind::Global
        | Kind::Table
        | Kind::Memory
        | Kind::Data
        | Kind::Elem => Imm::Index(c.u32()),
        Kind::Lane => Imm::Index(u32::from(c.byte())),
        Kind::CallIndirect
        | Kind::MemoryInit
        | Kind::MemoryCopy
        | Kind::TableCopy
        | Kind::TableInit
        | Kind::TypeField
        | Kind::TypeType
        | Kind::TypeData
        | Kind::TypeElem
        | Kind::TypeN => {
            let a = c.u32();
            Imm::Two(a, c.u32())
        }
        Kind::BrTable => {
            let n = c.u32();
            Imm::BrTable(Labels {
                cursor: c,
                left: u64::from(n) + 1,
            })
        }
        Kind::SelectT => {
            let n = c.u32();
            Imm::SelectT(ValTypes { cursor: c, left: n })
        }
        Kind::TryTable => {
            let block = c.block_type();
            let n = c.u32();
            Imm::TryTable(block, Catches { cursor: c, left: n })
        }
        Kind::MemArg => Imm::MemArg(c.mem_arg()),
        Kind::MemArgLane => {
            let m = c.mem_arg();
            Imm::MemArgLane(m, c.byte())
        }
        Kind::I32 => Imm::I32(i32::try_from(c.signed(32)).unwrap_or(0)),
        Kind::I64 => Imm::I64(c.signed(64)),
        Kind::F32 => Imm::F32(u32::from_le_bytes(c.array())),
        Kind::F64 => Imm::F64(u64::from_le_bytes(c.array())),
        Kind::V128 => Imm::V128(c.array()),
        Kind::Shuffle => Imm::Shuffle(c.array()),
        // (`ref.null`'s; the GC prefix's are `ref.test` and `ref.cast`.)
        Kind::HeapType if opcode.prefix() == 0 => Imm::Heap(c.heap_type()),
        Kind::HeapType => Imm::Ref(ref_of(false, c.heap_type())),
        Kind::NullHeapType => Imm::Ref(ref_of(true, c.heap_type())),
        Kind::BrOnCast => {
            let flags = c.byte();
            let label = c.u32();
            let from = ref_of(flags & 1 != 0, c.heap_type());
            let to = ref_of(flags & 2 != 0, c.heap_type());
            Imm::BrOnCast { label, from, to }
        }
    }
}

impl fmt::Display for HeapType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            HeapType::Func => "func",
            HeapType::Extern => "extern",
            HeapType::Any => "any",
            HeapType::Eq => "eq",
            HeapType::I31 => "i31",
            HeapType::Struct => "struct",
            HeapType::Array => "array",
            HeapType::Exn => "exn",
            HeapType::None => "none",
            HeapType::NoExtern => "noextern",
            HeapType::NoFunc => "nofunc",
            HeapType::NoExn => "noexn",
            HeapType::Index(i) => return write!(f, "{i}"),
        })
    }
}

impl fmt::Display for ValType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValType::I32 => f.write_str("i32"),
            ValType::I64 => f.write_str("i64"),
            ValType::F32 => f.write_str("f32"),
            ValType::F64 => f.write_str("f64"),
            ValType::V128 => f.write_str("v128"),
            ValType::Ref {
                nullable: true,
                heap,
            } if !matches!(heap, HeapType::Index(_)) => {
                // The shorthands: funcref, nullexternref, ...
                let short = match heap {
                    HeapType::None => "null",
                    HeapType::NoExtern => "nullextern",
                    HeapType::NoFunc => "nullfunc",
                    HeapType::NoExn => "nullexn",
                    _ => "",
                };
                if short.is_empty() {
                    write!(f, "{heap}ref")
                } else {
                    write!(f, "{short}ref")
                }
            }
            ValType::Ref { nullable, heap } => {
                write!(f, "(ref {}{heap})", if *nullable { "null " } else { "" })
            }
        }
    }
}

impl fmt::Display for BlockType {
    /// As it follows `block` (with its leading space, or nothing).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlockType::Empty => Ok(()),
            BlockType::Value(t) => write!(f, " (result {t})"),
            BlockType::Index(i) => write!(f, " (type {i})"),
        }
    }
}

/// Text made without allocating, for a token.
struct Buffer {
    bytes: [u8; 64],
    len: usize,
}

impl fmt::Write for Buffer {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        let to = self.bytes.get_mut(self.len..end).ok_or(fmt::Error)?;
        to.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// A token of `kind` whose text `args` makes.
fn token<S: TokenSink + ?Sized>(out: &mut S, kind: TokenKind, args: fmt::Arguments<'_>) {
    let mut b = Buffer {
        bytes: [0; 64],
        len: 0,
    };
    let _ = fmt::Write::write_fmt(&mut b, args);
    out.token(kind, core::str::from_utf8(&b.bytes[..b.len]).unwrap_or(""));
}

/// A thing's text, as `Display` makes it, as one token.
fn shown<S: TokenSink + ?Sized>(out: &mut S, kind: TokenKind, thing: &dyn fmt::Display) {
    token(out, kind, format_args!("{thing}"));
}

/// A float's text: decimal, `inf`, or `nan` (with its payload where it
/// isn't the canonical one).
struct Float {
    bits: u64,
    double: bool,
}

impl fmt::Display for Float {
    #[allow(clippy::cast_possible_truncation)] // An f32's bits, when not double.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (v, negative, nan) = if self.double {
            let v = f64::from_bits(self.bits);
            let payload = (self.bits & 0xF_FFFF_FFFF_FFFF, 0x8_0000_0000_0000);
            (v, self.bits >> 63 == 1, v.is_nan().then_some(payload))
        } else {
            let bits = self.bits as u32;
            let v = f32::from_bits(bits);
            let payload = (u64::from(bits & 0x7F_FFFF), 0x40_0000);
            (f64::from(v), bits >> 31 == 1, v.is_nan().then_some(payload))
        };
        let sign = if negative { "-" } else { "" };
        match nan {
            Some((payload, canonical)) if payload == canonical => return write!(f, "{sign}nan"),
            Some((payload, _)) => return write!(f, "{sign}nan:{payload:#x}"),
            None if v.is_infinite() => return write!(f, "{sign}inf"),
            None => {}
        }
        let a = v.abs();
        let exponent = a != 0.0 && !(1e-5..1e16).contains(&a);
        match (self.double, exponent) {
            (true, true) => write!(f, "{v:e}"),
            (true, false) => write!(f, "{v}"),
            (false, true) => write!(f, "{:e}", v as f32),
            (false, false) => write!(f, "{}", v as f32),
        }
    }
}

/// What the index immediate `n` of an instruction of `opcode` names: its
/// first index (`second` false) or its second; `None` for a label, lane,
/// or count.
pub fn index_referent(opcode: Opcode, second: bool, n: u32) -> Option<Referent> {
    Some(match (opcode.kind(), second) {
        (Kind::Func, false) => Referent::Function(FunctionIndex(n)),
        (
            Kind::Type
            | Kind::CallIndirect
            | Kind::TypeField
            | Kind::TypeType
            | Kind::TypeData
            | Kind::TypeElem
            | Kind::TypeN,
            false,
        )
        | (Kind::TypeType, true) => Referent::Type(TypeIndex(n)),
        (Kind::Tag, false) => Referent::Tag(TagIndex(n)),
        (Kind::Local, false) => Referent::Local(LocalIndex(n)),
        (Kind::Global, false) => Referent::Global(GlobalIndex(n)),
        (Kind::Table | Kind::TableCopy, _) | (Kind::CallIndirect | Kind::TableInit, true) => {
            Referent::Table(TableIndex(n))
        }
        (Kind::Memory | Kind::MemoryCopy, _) | (Kind::MemoryInit, true) => {
            Referent::Memory(MemoryIndex(n))
        }
        (Kind::Data | Kind::MemoryInit, false) | (Kind::TypeData, true) => {
            Referent::DataSegment(DataSegmentIndex(n))
        }
        (Kind::Elem | Kind::TableInit, false) | (Kind::TypeElem, true) => {
            Referent::ElementSegment(ElementSegmentIndex(n))
        }
        (Kind::TypeField, true) => Referent::Field(FieldIndex(n)),
        _ => return None,
    })
}

/// A sink of any size, as `dyn TokenSink` (a [`Names`] writes to one).
pub(crate) struct Forward<'a, S: ?Sized>(pub(crate) &'a mut S);

impl<S: TokenSink + ?Sized> TokenSink for Forward<'_, S> {
    #[inline]
    fn token(&mut self, kind: TokenKind, text: &str) {
        self.0.token(kind, text);
    }
}

/// An index: its name if `names` has one, else its number.
fn index<S: TokenSink + ?Sized, N: Names + ?Sized>(
    out: &mut S,
    names: &N,
    referent: Option<Referent>,
    n: u32,
) {
    let named = referent.is_some_and(|r| names.referent(r, Naming::Plain, &mut Forward(&mut *out)));
    if !named {
        token(out, TokenKind::Number, format_args!("{n}"));
    }
}

fn mem_arg<S: TokenSink + ?Sized, N: Names + ?Sized>(
    out: &mut S,
    names: &N,
    opcode: Opcode,
    m: &MemArg,
) {
    if m.memory != 0 {
        out.token(TokenKind::Punctuation, " ");
        let memory = Referent::Memory(MemoryIndex(m.memory));
        index(out, names, Some(memory), m.memory);
    }
    if m.offset != 0 {
        out.token(TokenKind::Punctuation, " ");
        out.token(TokenKind::Keyword, "offset=");
        token(out, TokenKind::Number, format_args!("{}", m.offset));
    }
    if m.align != opcode.natural_alignment() {
        out.token(TokenKind::Punctuation, " ");
        out.token(TokenKind::Keyword, "align=");
        let bytes = 1u64 << m.align.min(63);
        token(out, TokenKind::Number, format_args!("{bytes}"));
    }
}

/// Writes an instruction's text to `out`: its mnemonic, then its
/// immediates, indices as `names` names them.
pub(crate) fn write<S: TokenSink + ?Sized, N: Names + ?Sized>(
    opcode: Opcode,
    imm: Imm<'_>,
    names: &N,
    out: &mut S,
) {
    let kind = opcode.kind();
    out.token(TokenKind::Mnemonic, opcode.name());
    let space = |out: &mut S| out.token(TokenKind::Punctuation, " ");
    match imm {
        Imm::None => {}
        Imm::Block(b) => {
            if b != BlockType::Empty {
                shown(out, TokenKind::Keyword, &b);
            }
        }
        // Memory 0 needn't be named.
        Imm::Index(0) if kind == Kind::Memory => {}
        Imm::Index(i) => {
            space(out);
            index(out, names, index_referent(opcode, false, i), i);
        }
        Imm::Two(t, table) if kind == Kind::CallIndirect => {
            if table != 0 {
                space(out);
                index(out, names, index_referent(opcode, true, table), table);
            }
            out.token(TokenKind::Punctuation, " (");
            out.token(TokenKind::Keyword, "type");
            space(out);
            index(out, names, index_referent(opcode, false, t), t);
            out.token(TokenKind::Punctuation, ")");
        }
        Imm::Two(first, second) if matches!(kind, Kind::MemoryInit | Kind::TableInit) => {
            if second != 0 {
                space(out);
                index(out, names, index_referent(opcode, true, second), second);
            }
            space(out);
            index(out, names, index_referent(opcode, false, first), first);
        }
        Imm::Two(0, 0) if matches!(kind, Kind::MemoryCopy | Kind::TableCopy) => {}
        Imm::Two(a, b) => {
            space(out);
            index(out, names, index_referent(opcode, false, a), a);
            space(out);
            index(out, names, index_referent(opcode, true, b), b);
        }
        Imm::BrTable(labels) => {
            for l in labels {
                space(out);
                token(out, TokenKind::Number, format_args!("{l}"));
            }
        }
        Imm::SelectT(types) => {
            out.token(TokenKind::Punctuation, " (");
            out.token(TokenKind::Keyword, "result");
            for t in types {
                space(out);
                shown(out, TokenKind::Keyword, &t);
            }
            out.token(TokenKind::Punctuation, ")");
        }
        Imm::TryTable(block, catches) => {
            if block != BlockType::Empty {
                shown(out, TokenKind::Keyword, &block);
            }
            for c in catches {
                out.token(TokenKind::Punctuation, " (");
                let (keyword, tag, label) = match c {
                    Catch::Catch { tag, label } => ("catch", Some(tag), label),
                    Catch::CatchRef { tag, label } => ("catch_ref", Some(tag), label),
                    Catch::CatchAll { label } => ("catch_all", None, label),
                    Catch::CatchAllRef { label } => ("catch_all_ref", None, label),
                };
                out.token(TokenKind::Keyword, keyword);
                if let Some(tag) = tag {
                    space(out);
                    index(out, names, Some(Referent::Tag(TagIndex(tag))), tag);
                }
                space(out);
                token(out, TokenKind::Number, format_args!("{label}"));
                out.token(TokenKind::Punctuation, ")");
            }
        }
        Imm::MemArg(m) => mem_arg(out, names, opcode, &m),
        Imm::MemArgLane(m, lane) => {
            mem_arg(out, names, opcode, &m);
            space(out);
            token(out, TokenKind::Number, format_args!("{lane}"));
        }
        Imm::I32(v) => {
            space(out);
            token(out, TokenKind::Number, format_args!("{v}"));
        }
        Imm::I64(v) => {
            space(out);
            token(out, TokenKind::Number, format_args!("{v}"));
        }
        Imm::F32(bits) => {
            space(out);
            let f = Float {
                bits: u64::from(bits),
                double: false,
            };
            shown(out, TokenKind::Number, &f);
        }
        Imm::F64(bits) => {
            space(out);
            shown(out, TokenKind::Number, &Float { bits, double: true });
        }
        Imm::V128(b) => {
            space(out);
            out.token(TokenKind::Keyword, "i32x4");
            for lane in b.as_chunks::<4>().0 {
                space(out);
                let v = u32::from_le_bytes(*lane);
                token(out, TokenKind::Number, format_args!("{v:#010x}"));
            }
        }
        Imm::Shuffle(lanes) => {
            for l in lanes {
                space(out);
                token(out, TokenKind::Number, format_args!("{l}"));
            }
        }
        Imm::Heap(h) => {
            space(out);
            shown(out, TokenKind::Keyword, &h);
        }
        Imm::Ref(t) => {
            space(out);
            shown(out, TokenKind::Keyword, &t);
        }
        Imm::BrOnCast { label, from, to } => {
            space(out);
            token(out, TokenKind::Number, format_args!("{label}"));
            space(out);
            shown(out, TokenKind::Keyword, &from);
            space(out);
            shown(out, TokenKind::Keyword, &to);
        }
    }
}

/// An instruction's text ([`EncodedInstruction::text`]).
#[derive(Clone, Debug)]
pub struct Text<'a> {
    opcode: Opcode,
    imm: Imm<'a>,
}

impl fmt::Display for Text<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write(self.opcode, self.imm.clone(), &Unnamed, f);
        Ok(())
    }
}

impl fmt::Display for EncodedInstruction {
    /// Its text (a long vector's cut short: see
    /// [`text`](EncodedInstruction::text)).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.text(self.bytes()).fmt(f)
    }
}

/// How an instruction changes the nesting of blocks: +1 for one that
/// opens a block, -1 for `end`, and 0 for those (`else`, `catch`) that
/// continue one; for indenting a listing.
pub fn nesting(opcode: Opcode) -> i32 {
    match (opcode.prefix(), opcode.code()) {
        (0, 0x02..=0x04 | 0x06 | 0x1F) => 1,
        (0, 0x0B) => -1,
        // `delegate` ends a `try`.
        (0, 0x18) => -1,
        _ => 0,
    }
}

/// Whether an instruction continues the block it's in at the block's own
/// indentation (`else`, `catch`, `catch_all`).
pub fn is_continuation(opcode: Opcode) -> bool {
    matches!((opcode.prefix(), opcode.code()), (0, 0x05 | 0x07 | 0x19))
}
