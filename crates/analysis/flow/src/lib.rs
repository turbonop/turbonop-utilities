//! Code, independent of the instruction set: an instruction's length, how
//! control leaves it, and where to (an [`Insn`]), from whichever decoder
//! reads its architecture; a function's instructions swept in order; and
//! its basic blocks and the edges between them (its control-flow graph).
//!
//! Analyses that care how control moves (disassembly listings by block,
//! graphs, fingerprints) start here, not at a decoder: an
//! architecture with a decoder works with all of them.

#![no_std]
#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

use alloc::vec::Vec;

pub use turbonop_core::Arch;
use turbonop_isa_any::{AnyIsa, Capabilities, Config, Visit};

/// How control leaves an instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Flow {
    /// On to the next instruction.
    Next,
    /// A call: on to the next instruction, after.
    Call,
    /// An unconditional jump (direct or not).
    Jump,
    /// A conditional branch: to its target, or on.
    Branch,
    /// A return.
    Return,
    /// A trap or halt: nowhere.
    Stop,
}

impl Flow {
    /// Whether control may go on to the next instruction.
    pub fn falls_through(self) -> bool {
        matches!(self, Flow::Next | Flow::Call | Flow::Branch)
    }

    /// Whether the instruction ends a basic block.
    pub fn ends_block(self) -> bool {
        matches!(self, Flow::Jump | Flow::Branch | Flow::Return | Flow::Stop)
    }

    /// The flow of a decoder's [`ControlFlow`](turbonop_isa::ControlFlow):
    /// a system call goes on; a conditional jump (or return) is a branch;
    /// a conditional trap goes on.
    pub fn of(f: turbonop_isa::ControlFlow) -> Flow {
        use turbonop_isa::FlowKind as K;
        match (f.kind, f.conditional) {
            (K::Call, _) => Flow::Call,
            (K::Jump | K::Return, true) => Flow::Branch,
            (K::Jump, false) => Flow::Jump,
            (K::Return, false) => Flow::Return,
            (K::Trap, false) => Flow::Stop,
            _ => Flow::Next,
        }
    }
}

/// An instruction, as control flow sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Insn {
    /// Where it is.
    pub address: u64,
    /// Its length in bytes.
    pub len: u8,
    /// Where control goes after it.
    pub flow: Flow,
    /// A direct branch's or call's target.
    pub target: Option<u64>,
}

impl Insn {
    /// The address after it.
    pub fn end(&self) -> u64 {
        self.address.wrapping_add(u64::from(self.len))
    }
}

/// How code of an architecture is read, beyond its instruction set: its
/// words' byte order (big-endian: PowerPC's, but for `ppc64le`'s; MIPS's,
/// but for `mipsel`'s; an instruction set whose words are little-endian
/// whatever the image's byte order, as ARM64's, ignores it), and, for
/// MIPS, its ELF image's `e_flags` (its ISA level and ASEs) and the value
/// of `$gp` its code assumes, if known.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Mode {
    /// Whether its words are big-endian.
    pub big: bool,
    /// MIPS's ELF `e_flags`, if known.
    pub mips_flags: Option<u32>,
    /// MIPS's `$gp`, if known (its small data's and GOT's base).
    pub mips_gp: Option<u64>,
}

impl Mode {
    /// Big-endian code (`big`), or little-endian.
    pub fn endian(big: bool) -> Mode {
        Mode {
            big,
            mips_flags: None,
            mips_gp: None,
        }
    }
}

/// Which architectures [`decode`] reads.
pub fn decodes(arch: Arch) -> bool {
    matches!(
        arch,
        Arch::X86
            | Arch::X64
            | Arch::Arm64
            | Arch::Arm
            | Arch::RiscV32
            | Arch::RiscV64
            | Arch::LoongArch32
            | Arch::LoongArch64
            | Arch::PowerPc
            | Arch::PowerPc64
            | Arch::Mips
            | Arch::Mips64
    )
}

/// The instruction at the start of `bytes`, which is at `address`, or
/// `None` if it doesn't decode (or no decoder reads `arch`), its words
/// little-endian (as most code's are). For 32-bit ARM, an odd `address`
/// means T32 code (at the even one), as ELF symbols say; see
/// [`decode_arm32`]. See [`decode_in`] for big-endian code.
pub fn decode(arch: Arch, bytes: &[u8], address: u64) -> Option<Insn> {
    decode_in(arch, Mode::default(), bytes, address)
}

/// [`decode`], its code read as `mode` says.
pub fn decode_in(arch: Arch, mode: Mode, bytes: &[u8], address: u64) -> Option<Insn> {
    if arch == Arch::Arm {
        let thumb = address & 1 == 1;
        return decode_arm32(bytes, address & !1, thumb);
    }
    isa(arch, mode)?
        .visit(First { bytes, address })
        .map(|(i, _)| i)
}

/// The decoder `mode` says `arch`'s code is read with (but 32-bit ARM's:
/// see [`decode_arm32`]).
pub fn isa(arch: Arch, mode: Mode) -> Option<AnyIsa> {
    AnyIsa::new(
        arch,
        &Config {
            big_endian: mode.big,
            mips_flags: mode.mips_flags,
            riscv_features: None,
            x86_features: None,
        },
    )
}

/// The first instruction of `bytes` (at `address`), and whether it has a
/// delay slot.
struct First<'a> {
    bytes: &'a [u8],
    address: u64,
}

impl Visit for First<'_> {
    type Output = Option<(Insn, bool)>;
    fn visit<I: Capabilities>(self, isa: &I) -> Self::Output {
        let cx = isa.context(self.bytes, self.address);
        insn(isa, &cx, self.bytes, self.address)
    }
}

/// The instruction at the start of `bytes` (at `address`) as `isa` reads
/// it, and whether it has a delay slot.
fn insn<I: Capabilities>(
    isa: &I,
    cx: &I::Context,
    bytes: &[u8],
    address: u64,
) -> Option<(Insn, bool)> {
    let i = isa.decode(cx, bytes, address).ok()?;
    let f = isa.flow(cx, &i, address);
    Some((
        Insn {
            address,
            len: u8::try_from(I::len(&i)).ok()?,
            flow: Flow::of(f),
            target: f.direct_target(),
        },
        f.delay != turbonop_isa::Delay::None,
    ))
}

/// The MIPS features code read as `mode` has (see
/// [`turbonop_isa_any::mips_features`]).
pub fn mips_features_in(arch: Arch, mode: Mode) -> turbonop_mips::Features {
    turbonop_isa_any::mips_features(arch, mode.mips_flags)
}

/// Moves each delayed branch's flow to its delay slot (`delayed[k]`: the
/// instruction `k` has one), where it takes effect: so a block ends after
/// the slot, which runs on either way.
pub fn delay_slots(insns: &mut [Insn], delayed: &[bool]) {
    for k in 0..insns.len().saturating_sub(1) {
        if delayed.get(k) == Some(&true) && insns[k].flow != Flow::Next {
            insns[k + 1].flow = insns[k].flow;
            insns[k + 1].target = insns[k].target;
            insns[k].flow = Flow::Next;
            insns[k].target = None;
        }
    }
}

/// The A32 (or, if `thumb`, T32) instruction at the start of `bytes`,
/// which is at `address`, or `None` if it doesn't decode. ([`decode`]
/// can't tell which a 32-bit ARM function is: its symbol says.) IT blocks
/// aren't followed: a T32 instruction in one is taken as unconditional.
pub fn decode_arm32(bytes: &[u8], address: u64, thumb: bool) -> Option<Insn> {
    use turbonop_isa::Isa;
    let (i, f) = if thumb {
        let cx = turbonop_arm32::Context::new();
        let i = turbonop_arm32::T32.decode(&cx, bytes, address).ok()?;
        (i, turbonop_arm32::T32.flow(&cx, &i, address))
    } else {
        let i = turbonop_arm32::A32.decode(&(), bytes, address).ok()?;
        (i, turbonop_arm32::A32.flow(&(), &i, address))
    };
    Some(Insn {
        address,
        len: i.size(),
        flow: Flow::of(f),
        target: f.direct_target(),
    })
}

/// How control leaves a 32-bit ARM instruction. (A conditional A32
/// instruction that writes the PC is a branch; T32's conditions come from
/// IT blocks, which aren't followed: such an instruction is taken as
/// unconditional.)
pub fn arm32_flow(i: &turbonop_arm32::EncodedInstruction) -> Flow {
    use turbonop_isa::Isa;
    let f = if i.thumb() {
        turbonop_arm32::T32.flow(&turbonop_arm32::Context::new(), i, 0)
    } else {
        turbonop_arm32::A32.flow(&(), i, 0)
    };
    Flow::of(f)
}

/// The instructions of `code` (at `address`), in order, up to the first
/// that doesn't decode; and where that is (`None` if all did). Its words
/// are little-endian; see [`sweep_in`].
pub fn sweep(arch: Arch, code: &[u8], address: u64) -> (Vec<Insn>, Option<u64>) {
    sweep_in(arch, Mode::default(), code, address)
}

/// [`sweep`], its code read as `mode` says (as [`decode_in`]); a delayed
/// branch's flow (MIPS's) at its delay slot (see [`delay_slots`]).
pub fn sweep_in(arch: Arch, mode: Mode, code: &[u8], address: u64) -> (Vec<Insn>, Option<u64>) {
    if arch != Arch::Arm
        && let Some(isa) = isa(arch, mode)
    {
        return isa.visit(Sweep { code, address });
    }
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < code.len() {
        let pc = address.wrapping_add(at as u64);
        let Some(i) = decode_in(arch, mode, &code[at..], pc) else {
            return (out, Some(pc));
        };
        at += usize::from(i.len.max(1));
        out.push(i);
    }
    (out, None)
}

/// [`sweep_in`]'s, as one instruction set reads it.
struct Sweep<'a> {
    code: &'a [u8],
    address: u64,
}

impl Visit for Sweep<'_> {
    type Output = (Vec<Insn>, Option<u64>);
    fn visit<I: Capabilities>(self, isa: &I) -> Self::Output {
        let cx = isa.context(self.code, self.address);
        let mut out = Vec::new();
        let mut delayed = Vec::new();
        let mut at = 0usize;
        let mut stop = None;
        while at < self.code.len() {
            let pc = self.address.wrapping_add(at as u64);
            let Some((i, d)) = insn(isa, &cx, &self.code[at..], pc) else {
                stop = Some(pc);
                break;
            };
            at += usize::from(i.len.max(1));
            out.push(i);
            delayed.push(d);
        }
        if delayed.contains(&true) {
            delay_slots(&mut out, &delayed);
        }
        (out, stop)
    }
}

/// How control goes from one block to another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Edge {
    /// The block falls into the next.
    Next,
    /// A conditional branch's target.
    Taken,
    /// A conditional branch's way on.
    NotTaken,
    /// An unconditional jump's target.
    Jump,
}

/// A basic block: the instructions from `first`, `count` of them, and
/// where control goes from its last (by the blocks' indexes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// Its first instruction's index.
    pub first: usize,
    /// How many instructions it has.
    pub count: usize,
    /// The blocks control goes to from it, and how.
    pub successors: Vec<(usize, Edge)>,
}

/// A function's basic blocks, from its instructions (in address order,
/// from its entry): a block starts at the entry, at each branch's target
/// within the instructions, and after each branch, jump, return, or trap.
/// Branches to elsewhere (tail calls) and indirect jumps have no edge.
pub fn blocks(insns: &[Insn]) -> Vec<Block> {
    let Some(first) = insns.first() else {
        return Vec::new();
    };
    let starts_insn = |t: &u64| insns.binary_search_by_key(t, |i| i.address).is_ok();
    let mut starts: Vec<u64> = insns
        .iter()
        .filter(|i| matches!(i.flow, Flow::Jump | Flow::Branch))
        .filter_map(|i| i.target)
        .filter(starts_insn)
        .collect();
    starts.push(first.address);
    for w in insns.windows(2) {
        if w[0].flow.ends_block() {
            starts.push(w[1].address);
        }
    }
    starts.sort_unstable();
    starts.dedup();
    let index_of = |a: u64| {
        insns
            .binary_search_by_key(&a, |i| i.address)
            .unwrap_or(insns.len())
    };
    let mut out: Vec<Block> = Vec::with_capacity(starts.len());
    for (k, &s) in starts.iter().enumerate() {
        let first = index_of(s);
        let next = starts.get(k + 1).map_or(insns.len(), |&n| index_of(n));
        out.push(Block {
            first,
            count: next - first,
            successors: Vec::new(),
        });
    }
    let block_of = |a: u64| starts.binary_search(&a).ok();
    for k in 0..out.len() {
        let last = &insns[out[k].first + out[k].count - 1];
        let on = (k + 1 < out.len()).then_some(k + 1);
        let to = last.target.and_then(block_of);
        out[k].successors = match last.flow {
            Flow::Next | Flow::Call => on.map(|n| (n, Edge::Next)).into_iter().collect(),
            Flow::Jump => to.map(|t| (t, Edge::Jump)).into_iter().collect(),
            Flow::Branch => to
                .map(|t| (t, Edge::Taken))
                .into_iter()
                .chain(on.map(|n| (n, Edge::NotTaken)))
                .collect(),
            Flow::Return | Flow::Stop => Vec::new(),
        };
    }
    out
}

/// The addresses branched to within `insns` (a function's): where labels go.
pub fn branch_targets(insns: &[Insn]) -> Vec<u64> {
    let mut t: Vec<u64> = insns
        .iter()
        .filter(|i| matches!(i.flow, Flow::Jump | Flow::Branch))
        .filter_map(|i| i.target)
        .filter(|t| insns.binary_search_by_key(t, |i| i.address).is_ok())
        .collect();
    t.sort_unstable();
    t.dedup();
    t
}

#[cfg(test)]
mod tests;
