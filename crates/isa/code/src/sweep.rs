//! Sweeps: code decoded in order, each instruction's length, how control
//! leaves it, and where to (an [`InstructionFlow`]), for any architecture
//! [`turbonop_isa_any`] reads, dispatched once per buffer.

use alloc::borrow::Cow;
use alloc::vec::Vec;

use turbonop_core::Arch;
use turbonop_isa::{Delay, Encode};
use turbonop_isa_any::{AnyIsa, Config, VisitEncode};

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

/// An instruction, as control flow sees it: where it is, how long, and
/// where control goes after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InstructionFlow {
    /// Where it is.
    pub address: u64,
    /// Its length in bytes.
    pub len: u8,
    /// Where control goes after it.
    pub flow: Flow,
    /// A direct branch's or call's target.
    pub target: Option<u64>,
}

impl InstructionFlow {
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
/// its global pointer's register holds, if known; and whether it is
/// position-independent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Mode {
    /// Whether its words are big-endian.
    pub big: bool,
    /// MIPS's ELF `e_flags`, if known.
    pub mips_flags: Option<u32>,
    /// What the register that data is reached from holds wherever the code
    /// runs, if known: MIPS's `$gp`, 64-bit PowerPC's `r2` (its table of
    /// contents' pointer), RISC-V's `gp`.
    pub global_pointer: Option<u64>,
    /// Whether the code is known to be position-independent: a constant in
    /// it is then a number, never an address (x86-64's: other instruction
    /// sets' constants are told apart otherwise).
    pub position_independent: bool,
    /// Whether 32-bit ARM's instructions are big-endian, as its data is
    /// (`big`): an old image's, not linked BE8.
    pub arm_big_code: bool,
    /// Whether 32-bit x86 code's constants may be addresses: where no
    /// relocations say which are (an ELF program linked at its address; a
    /// PE image linked `/FIXED`).
    pub x86_absolute: bool,
}

impl Mode {
    /// Big-endian code (`big`), or little-endian.
    pub fn endian(big: bool) -> Mode {
        Mode {
            big,
            mips_flags: None,
            global_pointer: None,
            position_independent: false,
            arm_big_code: false,
            x86_absolute: false,
        }
    }
}

/// Which architectures [`decode`] and [`sweep`] read: those
/// [`turbonop_isa_any`] has.
pub fn decodes(arch: Arch) -> bool {
    AnyIsa::new(arch, &Config::default()).is_some()
}

/// The instruction set `mode` says `arch`'s code at `address` is read
/// with: for 32-bit ARM, T32 if `address` is odd (as ELF symbols say), else
/// A32. `None` for an architecture none reads.
pub fn isa(arch: Arch, mode: Mode, address: u64) -> Option<AnyIsa> {
    AnyIsa::new(
        arch,
        &Config {
            big_endian: mode.big,
            mips_flags: mode.mips_flags,
            riscv_features: None,
            x86_features: None,
            thumb: arch == Arch::Arm && address & 1 == 1,
        },
    )
}

/// Where code at `address` starts: 32-bit ARM's T32 code at the even
/// address below an odd one.
fn start(arch: Arch, address: u64) -> u64 {
    if arch == Arch::Arm {
        address & !1
    } else {
        address
    }
}

/// `code`, its instructions little-endian, as the decoders here read them:
/// a copy, if `mode` says they are big-endian ([`Mode::arm_big_code`]) and
/// `address` is 32-bit ARM's. (The words among them are then
/// little-endian too, as long as they are words of 32 bits, in A32's, or of
/// 16, in T32's.)
pub fn little_endian(arch: Arch, mode: Mode, code: &[u8], address: u64) -> Cow<'_, [u8]> {
    if arch != Arch::Arm || !mode.arm_big_code {
        return Cow::Borrowed(code);
    }
    let size = if address & 1 == 1 { 2 } else { 4 };
    let mut out = code.to_vec();
    for unit in out.chunks_exact_mut(size) {
        unit.reverse();
    }
    Cow::Owned(out)
}

/// The instruction at the start of `bytes`, which is at `address`, or
/// `None` if it doesn't decode (or nothing reads `arch`), its words
/// little-endian (as most code's are). For 32-bit ARM, an odd `address`
/// means T32 code (at the even one), as ELF symbols say. See [`decode_in`]
/// for big-endian code.
///
/// One instruction alone has no function around it: its context (T32's
/// IT blocks, WebAssembly's blocks, MSIL's `switch` tables) is empty. A T32
/// instruction in an IT block is taken as unconditional; a sweep
/// ([`sweep`]) follows them.
pub fn decode(arch: Arch, bytes: &[u8], address: u64) -> Option<InstructionFlow> {
    decode_in(arch, Mode::default(), bytes, address)
}

/// [`decode`], its code read as `mode` says.
pub fn decode_in(arch: Arch, mode: Mode, bytes: &[u8], address: u64) -> Option<InstructionFlow> {
    let first = bytes.get(..bytes.len().min(16)).unwrap_or(bytes);
    let bytes = if arch == Arch::Arm { first } else { bytes };
    isa(arch, mode, address)?
        .visit_encode(First {
            bytes: &little_endian(arch, mode, bytes, address),
            address: start(arch, address),
        })
        .map(|(i, _)| i)
}

/// The first instruction of `bytes` (at `address`), and whether it has a
/// delay slot.
struct First<'a> {
    bytes: &'a [u8],
    address: u64,
}

impl VisitEncode for First<'_> {
    type Output = Option<(InstructionFlow, bool)>;
    fn visit<I: Encode>(self, isa: &I) -> Self::Output {
        instruction_flow(isa, &I::Context::default(), self.bytes, self.address)
    }
}

/// The instruction at the start of `bytes` (at `address`) as `isa` reads
/// it, and whether it has a delay slot.
#[inline]
fn instruction_flow<I: Encode>(
    isa: &I,
    cx: &I::Context,
    bytes: &[u8],
    address: u64,
) -> Option<(InstructionFlow, bool)> {
    let i = isa.decode(cx, bytes, address).ok()?;
    let f = isa.flow(cx, &i, address);
    Some((
        InstructionFlow {
            address,
            len: u8::try_from(I::len(&i)).ok()?,
            flow: Flow::of(f),
            target: f.direct_target(),
        },
        f.delay != Delay::None,
    ))
}

/// Moves each delayed branch's flow to its delay slot (`delayed[k]`: the
/// instruction `k` has one), where it takes effect: so a block ends after
/// the slot, which runs on either way.
pub fn delay_slots(instructions: &mut [InstructionFlow], delayed: &[bool]) {
    for k in 0..instructions.len().saturating_sub(1) {
        if delayed.get(k) == Some(&true) && instructions[k].flow != Flow::Next {
            instructions[k + 1].flow = instructions[k].flow;
            instructions[k + 1].target = instructions[k].target;
            instructions[k].flow = Flow::Next;
            instructions[k].target = None;
        }
    }
}

/// The instructions of `code` (at `address`), in order, up to the first
/// that doesn't decode, but for the data among them (32-bit ARM's literals
/// and jump tables: see [`turbonop_isa::Isa::data_end`]); and where that is
/// (`None` if all did). Its words
/// are little-endian; see [`sweep_in`]. For 32-bit ARM, an odd `address`
/// means T32 code, as for [`decode`].
pub fn sweep(arch: Arch, code: &[u8], address: u64) -> (Vec<InstructionFlow>, Option<u64>) {
    sweep_in(arch, Mode::default(), code, address)
}

/// [`sweep`], its code read as `mode` says (as [`decode_in`]); the code's
/// context (T32's IT blocks, WebAssembly's blocks, MSIL's `switch` tables)
/// read from it once; a delayed branch's flow (MIPS's) at its delay slot
/// (see [`delay_slots`]).
pub fn sweep_in(
    arch: Arch,
    mode: Mode,
    code: &[u8],
    address: u64,
) -> (Vec<InstructionFlow>, Option<u64>) {
    let start = start(arch, address);
    match isa(arch, mode, address) {
        Some(isa) => isa.visit_encode(Sweep {
            code: &little_endian(arch, mode, code, address),
            address: start,
        }),
        None => (Vec::new(), (!code.is_empty()).then_some(start)),
    }
}

/// [`sweep_in`]'s, as one instruction set reads it.
struct Sweep<'a> {
    code: &'a [u8],
    address: u64,
}

impl VisitEncode for Sweep<'_> {
    type Output = (Vec<InstructionFlow>, Option<u64>);
    fn visit<I: Encode>(self, isa: &I) -> Self::Output {
        let cx = isa.context(self.code, self.address);
        let mut out: Vec<InstructionFlow> = Vec::new();
        // Whether the last instruction has a delay slot.
        let mut delayed = false;
        let mut at = 0usize;
        let mut stop = None;
        while at < self.code.len() {
            let pc = self.address.wrapping_add(at as u64);
            if let Some(end) = isa.data_end(&cx, pc) {
                at = usize::try_from(end.wrapping_sub(self.address))
                    .unwrap_or(usize::MAX)
                    .max(at + 1);
                continue;
            }
            let Some((mut i, d)) = instruction_flow(isa, &cx, &self.code[at..], pc) else {
                stop = Some(pc);
                break;
            };
            at += usize::from(i.len.max(1));
            // (As `delay_slots` moves it.)
            if delayed
                && let Some(last) = out.last_mut()
                && last.flow != Flow::Next
            {
                (i.flow, i.target) = (last.flow, last.target);
                (last.flow, last.target) = (Flow::Next, None);
            }
            out.push(i);
            delayed = d;
        }
        (out, stop)
    }
}
