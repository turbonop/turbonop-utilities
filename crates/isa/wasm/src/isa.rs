//! WebAssembly on turbonop-isa's interface: [`Wasm`], the decoder
//! ([`Isa`]), and its text ([`Format`]).

use alloc::boxed::Box;
use alloc::vec::Vec;

use turbonop_core::ErrorKind;
use turbonop_isa::{
    Attributes, ControlFlow, DecodeError, FlowKind, Format, Isa, Names, Target, TokenSink,
};

use crate::code::{self, Cursor, EncodedInstruction, MAX_LENGTH};
use crate::ops::{Kind, Opcode};

/// WebAssembly's decoder. (It has no configuration: it decodes every
/// proposal it knows.)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Wasm;

/// Where a branch goes: an instruction's address, or nowhere known.
const UNKNOWN: u64 = u64::MAX;

/// What a scan of a function's code finds that its instructions' queries
/// need: where each branch goes (a label is a block, whose end only the
/// whole function shows), and the bytes of each instruction longer than
/// [`MAX_LENGTH`] (an [`EncodedInstruction`] holds its head).
///
/// A branch to a block goes to the block's `end`; to a loop, to the
/// `loop`; to the function's own block, to its last `end` (which
/// returns). An `if` goes, when its condition is false, past its `else`,
/// or to its `end`; an `else` (and a legacy `catch`, reached from the end
/// of its `try`'s body), to its block's `end`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Context {
    /// Each long instruction's address and bytes, by address.
    long: Vec<(u64, Box<[u8]>)>,
    /// Each branch's address and its destinations
    /// (`destinations[start..start + count]`), by address.
    branches: Vec<(u64, u32, u32)>,
    destinations: Vec<u64>,
    /// The function's last `end`'s address.
    end: Option<u64>,
}

impl Context {
    /// The bytes of the instruction at `address`: its own if it's whole,
    /// else the scan's (`None` if the scan didn't find it).
    pub fn bytes<'a>(&'a self, i: &'a EncodedInstruction, address: u64) -> Option<&'a [u8]> {
        if i.is_whole() {
            return Some(i.bytes());
        }
        let k = self.long.binary_search_by_key(&address, |l| l.0).ok()?;
        Some(&self.long[k].1)
    }

    /// Where the branch at `address` may go (each of a `br_table`'s
    /// labels, the default last): instructions' addresses
    /// ([`u64::MAX`] for a label the scan couldn't place).
    pub fn destinations(&self, address: u64) -> Option<&[u64]> {
        let k = self.branches.binary_search_by_key(&address, |b| b.0).ok()?;
        let (_, start, count) = self.branches[k];
        self.destinations
            .get(start as usize..start as usize + count as usize)
    }

    /// The address of the function's last `end` (which returns).
    pub fn function_end(&self) -> Option<u64> {
        self.end
    }

    /// Adds the bytes of a long instruction at `address` (for code made
    /// otherwise than by [`Isa::context`]).
    pub fn insert(&mut self, address: u64, bytes: &[u8]) {
        match self.long.binary_search_by_key(&address, |l| l.0) {
            Ok(k) => self.long[k].1 = bytes.into(),
            Err(k) => self.long.insert(k, (address, bytes.into())),
        }
    }
}

/// A block, as the scan finds it.
#[derive(Clone, Copy)]
struct Block {
    opener: u64,
    is_loop: bool,
    /// Past its `else`, if it has one.
    otherwise: Option<u64>,
    end: Option<u64>,
}

/// How an instruction shapes the function's blocks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Open {
        is_loop: bool,
    },
    Else,
    End,
    /// It names labels (a branch, `catch` continuing a `try`).
    Branch,
    Other,
}

fn shape(opcode: Opcode) -> Shape {
    match (opcode.prefix(), opcode.code()) {
        (0, 0x03) => Shape::Open { is_loop: true },
        (0, 0x02 | 0x04 | 0x06 | 0x1F) => Shape::Open { is_loop: false },
        (0, 0x05) => Shape::Else,
        // `end`; `delegate` ends a `try`.
        (0, 0x0B | 0x18) => Shape::End,
        (0, 0x07 | 0x0C | 0x0D | 0x0E | 0x19 | 0xD5 | 0xD6) | (0xFB, 0x18 | 0x19) => Shape::Branch,
        _ => Shape::Other,
    }
}

/// The destination of label `depth` within `stack` (innermost last).
fn destination(stack: &[usize], blocks: &[Block], depth: u32, end: Option<u64>) -> u64 {
    let depth = depth as usize;
    if depth == stack.len() {
        return end.unwrap_or(UNKNOWN);
    }
    let Some(&b) = stack
        .len()
        .checked_sub(depth + 1)
        .and_then(|k| stack.get(k))
    else {
        return UNKNOWN;
    };
    let b = blocks[b];
    if b.is_loop {
        b.opener
    } else {
        b.end.unwrap_or(UNKNOWN)
    }
}

/// The flow of a jump to `cx`'s destination of the branch at `address`.
fn jump(cx: &Context, address: u64) -> ControlFlow {
    let target = match cx.destinations(address) {
        Some(&[d]) if d != UNKNOWN => Target::Direct(d),
        _ => Target::None,
    };
    ControlFlow::new(FlowKind::Jump, target)
}

impl Isa for Wasm {
    type EncodedInstruction = EncodedInstruction;
    type Opcode = Opcode;
    type Context = Context;

    const MIN_LENGTH: usize = 1;
    const MAX_LENGTH: usize = MAX_LENGTH;
    const ALIGNMENT: usize = 1;

    /// The context of a function whose instructions (its body after its
    /// locals: [`code::locals`]' `code_start`) are `code`, at `address`.
    fn context(&self, code: &[u8], address: u64) -> Context {
        let mut cx = Context::default();
        // The instructions that shape blocks or branch, in order.
        let mut shaped: Vec<(usize, EncodedInstruction)> = Vec::new();
        let mut blocks: Vec<Block> = Vec::new();
        let mut stack: Vec<usize> = Vec::new();
        for (offset, i) in code::instructions(code) {
            let Ok(i) = i else { break };
            let at = address.wrapping_add(offset as u64);
            if !i.is_whole()
                && let Some(bytes) = code.get(offset..offset + i.len())
            {
                cx.long.push((at, bytes.into()));
            }
            let s = shape(i.opcode());
            match s {
                Shape::Open { is_loop } => {
                    stack.push(blocks.len());
                    blocks.push(Block {
                        opener: at,
                        is_loop,
                        otherwise: None,
                        end: None,
                    });
                }
                Shape::Else => {
                    if let Some(&b) = stack.last() {
                        blocks[b].otherwise = Some(at.wrapping_add(i.len() as u64));
                    }
                }
                Shape::End => match stack.pop() {
                    Some(b) => blocks[b].end = Some(at),
                    None => cx.end = Some(at),
                },
                Shape::Branch | Shape::Other => {}
            }
            if s != Shape::Other {
                shaped.push((offset, i));
            }
            if cx.end.is_some() {
                break;
            }
        }
        // (In address order already, unless `address` wraps.)
        cx.long.sort_by_key(|l| l.0);
        // Each branch's destinations, the blocks now known.
        stack.clear();
        let mut destinations: Vec<u64> = Vec::new();
        let mut branches: Vec<(u64, u32, u32)> = Vec::new();
        let mut next = 0;
        for (offset, i) in shaped {
            let at = address.wrapping_add(offset as u64);
            let start = destinations.len();
            let opcode = i.opcode();
            match shape(opcode) {
                Shape::Open { .. } => {
                    if opcode.code() == 0x04 {
                        // `if`: past its `else`, or to its `end`.
                        let b = blocks[next];
                        destinations.push(b.otherwise.or(b.end).unwrap_or(UNKNOWN));
                    }
                    stack.push(next);
                    next += 1;
                }
                Shape::Else => {
                    let b = stack.last().map(|&b| blocks[b]);
                    destinations.push(b.and_then(|b| b.end).unwrap_or(UNKNOWN));
                }
                Shape::End => {
                    stack.pop();
                }
                Shape::Branch => {
                    let bytes = cx.bytes(&i, at).unwrap_or(i.bytes());
                    let mut c = Cursor::after_opcode(bytes);
                    match opcode.kind() {
                        // A legacy `catch`: to its `try`'s end.
                        Kind::Tag | Kind::None => {
                            let b = stack.last().map(|&b| blocks[b]);
                            destinations.push(b.and_then(|b| b.end).unwrap_or(UNKNOWN));
                        }
                        Kind::BrTable => {
                            let n = c.u32();
                            for _ in 0..=n {
                                if c.is_at_end() {
                                    break;
                                }
                                let d = destination(&stack, &blocks, c.u32(), cx.end);
                                destinations.push(d);
                            }
                        }
                        Kind::BrOnCast => {
                            c.byte();
                            let d = destination(&stack, &blocks, c.u32(), cx.end);
                            destinations.push(d);
                        }
                        _ => {
                            let d = destination(&stack, &blocks, c.u32(), cx.end);
                            destinations.push(d);
                        }
                    }
                }
                Shape::Other => {}
            }
            let count = destinations.len() - start;
            if count > 0 {
                #[allow(clippy::cast_possible_truncation)] // (Of a slice.)
                branches.push((at, start as u32, count as u32));
            }
        }
        cx.destinations = destinations;
        cx.branches = branches;
        cx.branches.sort_by_key(|b| b.0);
        cx
    }

    fn decode(&self, _: &Context, bytes: &[u8], _: u64) -> Result<EncodedInstruction, DecodeError> {
        code::decode(bytes).map_err(|e| match e.kind {
            ErrorKind::Truncated => DecodeError::Truncated {
                needed: u8::try_from(e.offset.saturating_add(1)).unwrap_or(u8::MAX),
            },
            _ => DecodeError::Undefined,
        })
    }

    #[inline]
    fn bytes(i: &EncodedInstruction) -> &[u8] {
        i.bytes()
    }

    #[inline]
    fn len(i: &EncodedInstruction) -> usize {
        i.len()
    }

    #[inline]
    fn opcode(i: &EncodedInstruction) -> Opcode {
        i.opcode()
    }

    /// Branches (`br`, and `br_table` by its table) jump, and the
    /// conditional ones (`br_if`, `br_on_null`, `br_on_non_null`,
    /// `br_on_cast`, `br_on_cast_fail`, and `if` when false) jump if a
    /// condition holds, each where [`Context`] says; `else` (and a
    /// legacy `catch`) jumps to its block's end; calls call a function an
    /// index names (`call`: no address, `Target::None`) or one computed
    /// (`call_indirect`, `call_ref`); tail calls jump likewise; `return`,
    /// and the function's last `end`, return; `unreachable` and the
    /// throws trap.
    fn flow(&self, cx: &Context, i: &EncodedInstruction, address: u64) -> ControlFlow {
        let opcode = i.opcode();
        match (opcode.prefix(), opcode.code()) {
            (0, 0x00 | 0x08 | 0x09 | 0x0A) => ControlFlow::TRAP,
            (0, 0x04 | 0x0D | 0xD5 | 0xD6) | (0xFB, 0x18 | 0x19) => jump(cx, address).when(true),
            (0, 0x05 | 0x07 | 0x0C | 0x19) => jump(cx, address),
            (0, 0x0B) if cx.end == Some(address) => ControlFlow::RETURN,
            (0, 0x0E) => ControlFlow::new(FlowKind::Jump, Target::Table),
            (0, 0x0F) => ControlFlow::RETURN,
            (0, 0x10) => ControlFlow::new(FlowKind::Call, Target::None),
            (0, 0x11 | 0x14) => ControlFlow::new(FlowKind::Call, Target::Indirect),
            (0, 0x12) => ControlFlow::new(FlowKind::Jump, Target::None),
            (0, 0x13 | 0x15) => ControlFlow::new(FlowKind::Jump, Target::Indirect),
            _ => ControlFlow::NEXT,
        }
    }

    fn table_targets(
        &self,
        cx: &Context,
        i: &EncodedInstruction,
        address: u64,
        f: &mut dyn FnMut(u64),
    ) {
        if i.opcode().kind() == Kind::BrTable {
            for &d in cx.destinations(address).unwrap_or_default() {
                if d != UNKNOWN {
                    f(d);
                }
            }
        }
    }

    fn attributes(&self, i: &EncodedInstruction) -> Attributes {
        let opcode = i.opcode();
        match (opcode.prefix(), opcode.code()) {
            (0, 0x01) => Attributes::NOP,
            // atomic.fence, and the compiler's fence.
            (0xFE, 0x03 | 0xFF) => Attributes::BARRIER,
            (0xFE, _) => Attributes::ATOMIC,
            _ => Attributes::NONE,
        }
    }
}

/// The syntax WebAssembly's text is in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Syntax {
    /// The text format's plain instructions: `i32.load offset=16`,
    /// `call 3`, `br_table 0 1 2`.
    #[default]
    Text,
}

impl Format for Wasm {
    type Syntax = Syntax;

    /// The instruction as the text format writes it, indices as `names`
    /// names them (a function's, a global's, ...: their referents), or
    /// as numbers.
    fn format<S: TokenSink + ?Sized, N: Names + ?Sized>(
        &self,
        cx: &Context,
        i: &EncodedInstruction,
        address: u64,
        _: Syntax,
        names: &N,
        out: &mut S,
    ) {
        let bytes = cx.bytes(i, address).unwrap_or(i.bytes());
        code::write(i.opcode(), i.immediates_in(bytes), names, out);
    }
}
