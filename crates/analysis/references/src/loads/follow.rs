//! Follows constants through one function's code, block by block, to the
//! calls it makes: what each passes in its first arguments, and what it
//! calls, on any instruction set whose decoder says what its instructions
//! compute ([`turbonop_isa::Assignments`]).
//!
//! What a register (or a slot of the function's stack frame) holds is known
//! from what set it, on every way there: where two ways differ, it isn't.
//! Memory that something else may write is never read.
//!
//! A value is *certain* at a call if it was set in the block that makes the
//! call, with no call between: nothing else can come between them. One that
//! came from another block, or lived through a call, is as the code read
//! says; but a landing pad, a `switch` whose table isn't followed, or a cold
//! part of the function may lead there another way.

use std::collections::BTreeMap;

use turbonop_core::Arch;
use turbonop_flow::blocks;
use turbonop_isa::{
    Assignment, Assignments, Base, BinaryOperator, Delay, Destination, FlowKind, MemoryAccess,
    Register, RegisterSet, Term, Update, Value as Computed,
};
use turbonop_isa_any::AnyIsa;
use turbonop_isa_code::{Flow, Mode};

mod convention;
mod machine;

use convention::Convention;
use machine::Machine;

/// How many arguments of a call are followed.
pub(super) const ARGUMENTS: usize = 4;

/// What a register or a stack slot holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Value {
    /// A number (an absolute address, perhaps).
    Constant(u64),
    /// An address in the image.
    Address(u64),
    /// What the loader puts in the slot at this address: another module's
    /// function.
    Import(u64),
    /// The function's own argument.
    Argument(u8),
    /// What the call at this address returned.
    Result(u64),
    /// An address in the stack: from what the stack pointer was at a place
    /// (the function's start: 0), so far.
    Stack(u64, i64),
}

/// A value, and whether something could have come between where it was set
/// and here (see the module's documentation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Held {
    pub value: Value,
    pub certain: bool,
}

/// A call (or a jump to another function), and what it passes.
#[derive(Clone, Copy, Debug)]
pub(super) struct Site {
    /// The instruction.
    pub at: u64,
    /// What it calls: an address, or an import.
    pub to: Value,
    /// Its first arguments, those known.
    pub arguments: [Option<Held>; ARGUMENTS],
    /// Where the register a stub it goes to reaches the global offset table
    /// from points, if known (32-bit PowerPC's `r30`: each object file's
    /// code has its own).
    pub base: Option<u64>,
}

/// What a function's code does that matters here.
#[derive(Clone, Debug, Default)]
pub(super) struct Followed {
    pub sites: Vec<Site>,
    /// The addresses it computes, that aren't of its own code, in order.
    pub addresses: Vec<u64>,
    /// Whether it jumps somewhere this doesn't follow it to (a `switch`'s
    /// table).
    pub jumps: bool,
    /// Whether all of it was read.
    pub whole: bool,
}

/// What is known of memory, and how an image's constants are addresses.
pub(super) trait Memory: Sync {
    /// What `size` bytes at `address` hold, if nothing changes them once
    /// the image is loaded.
    fn load(&self, address: u64, size: u32) -> Option<Value>;
    /// The address in the image a constant is.
    fn address(&self, constant: u64) -> u64;
    /// The first bytes of the code at `address`.
    fn code(&self, address: u64) -> &[u8];
}

/// Whether [`follow`] reads `arch`'s code.
pub(super) fn reads(arch: Arch) -> bool {
    matches!(
        arch,
        Arch::X86
            | Arch::X64
            | Arch::Arm64
            | Arch::RiscV32
            | Arch::RiscV64
            | Arch::LoongArch32
            | Arch::LoongArch64
            | Arch::Arm
            | Arch::Mips
            | Arch::Mips64
            | Arch::PowerPc
            | Arch::PowerPc64
    )
}

/// The calls of the function `code`, at `address`. `windows`: the platform
/// passes arguments as Windows does. `entries`: where code apart from it
/// jumps into it. `base`: where a stub's caller has the register it reaches
/// the global offset table from point (32-bit x86's `ebx`, 32-bit PowerPC's
/// `r30`). Nothing, if [`reads`] isn't so.
#[allow(clippy::too_many_arguments)]
pub(super) fn follow(
    arch: Arch,
    mode: Mode,
    windows: bool,
    code: &[u8],
    address: u64,
    entries: &[u64],
    base: Option<u64>,
    memory: &dyn Memory,
) -> Followed {
    if !reads(arch) {
        return Followed::default();
    }
    let width = arch.pointer_size().map_or(8, u32::from);
    let (flows, stop) = turbonop_isa_code::sweep_in(arch, mode, code, address);
    // (32-bit ARM's T32 code: at the even address.)
    let entry = address;
    let address = if arch == Arch::Arm {
        address & !1
    } else {
        address
    };
    let input = Input {
        code: &turbonop_isa_code::little_endian(arch, mode, code, entry),
        address,
        entries,
        base,
        memory,
        blocks: blocks(&flows),
        flows: &flows,
        whole: stop.is_none_or(|at| only_padding(&flows, code, address, at)),
    };
    let pointer = mode.global_pointer;
    match turbonop_isa_code::isa(arch, mode, entry) {
        Some(AnyIsa::X86(isa)) => run(&isa, &input, &convention::x86(width, windows)),
        Some(AnyIsa::Arm64(isa)) => run(&isa, &input, &convention::arm64()),
        Some(AnyIsa::RiscV(isa)) => run(&isa, &input, &convention::riscv(width, pointer)),
        Some(AnyIsa::LoongArch(isa)) => run(&isa, &input, &convention::loongarch(width)),
        Some(AnyIsa::A32(isa)) => run(&isa, &input, &convention::arm32()),
        Some(AnyIsa::T32(isa)) => run(&isa, &input, &convention::arm32()),
        Some(AnyIsa::Mips(isa)) => run(&isa, &input, &convention::mips(width, pointer, address)),
        Some(AnyIsa::PowerPc(isa)) => {
            run(&isa, &input, &convention::powerpc(width, pointer, address))
        }
        _ => Followed::default(),
    }
}

/// Whether what doesn't decode in `code`, from `stop` on, is no more than
/// zeros that no instruction goes on to: what is between functions
/// (PowerPC's end in a table that says nothing).
fn only_padding(
    flows: &[turbonop_isa_code::InstructionFlow],
    code: &[u8],
    address: u64,
    stop: u64,
) -> bool {
    let rest = stop
        .checked_sub(address)
        .and_then(|at| code.get(usize::try_from(at).ok()?..));
    rest.is_some_and(|rest| rest.iter().all(|&b| b == 0))
        && flows
            .last()
            .is_some_and(|i| matches!(i.flow, Flow::Jump | Flow::Return | Flow::Stop))
        && flows.iter().all(|i| i.target != Some(stop))
}

/// A function to follow.
struct Input<'a> {
    code: &'a [u8],
    address: u64,
    entries: &'a [u64],
    base: Option<u64>,
    memory: &'a dyn Memory,
    flows: &'a [turbonop_isa_code::InstructionFlow],
    blocks: Vec<turbonop_flow::Block>,
    /// Whether all its instructions decoded.
    whole: bool,
}

/// What is known at a place in the code.
#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    /// By storage.
    registers: Vec<Option<Held>>,
    /// The stack's slots, by where they are (see [`Value::Stack`]): how many
    /// bytes, and what they hold.
    slots: BTreeMap<(u64, i64), (u32, Held)>,
}

impl State {
    fn unknown(count: usize) -> State {
        State {
            registers: vec![None; count],
            slots: BTreeMap::new(),
        }
    }

    /// What both know. Whether this changed.
    fn meet(&mut self, other: &State) -> bool {
        let mut changed = false;
        for (a, b) in self.registers.iter_mut().zip(&other.registers) {
            let both = meet(*a, *b);
            changed |= both != *a;
            *a = both;
        }
        let before = self.slots.len();
        self.slots.retain(|k, (size, held)| {
            let Some((other_size, other)) = other.slots.get(k) else {
                return false;
            };
            let both = meet(Some(*held), Some(*other)).filter(|_| size == other_size);
            if let Some(both) = both {
                changed |= both != *held;
                *held = both;
            }
            both.is_some()
        });
        changed | (before != self.slots.len())
    }

    /// Something else may have come between: nothing is certain now.
    fn doubt(&mut self) {
        let all = self.registers.iter_mut().flatten();
        for h in all.chain(self.slots.values_mut().map(|s| &mut s.1)) {
            h.certain = false;
        }
    }

    /// `size` bytes at `place` are written (none: how many isn't known).
    fn wrote(&mut self, place: Place, size: Option<u32>) {
        match (place, size) {
            // (Not the stack.)
            (Place::Address(_), _) => {}
            (Place::Stack(base, at), Some(size)) => {
                let end = at.saturating_add(i64::from(size));
                // (Another base's slots may be the same ones.)
                self.slots.retain(|&(b, s), (n, _)| {
                    b == base && (s >= end || s.saturating_add(i64::from(*n)) <= at)
                });
            }
            (Place::Unknown | Place::Stack(..), _) => self.slots.clear(),
        }
    }
}

fn meet(a: Option<Held>, b: Option<Held>) -> Option<Held> {
    let (a, b) = (a?, b?);
    (a.value == b.value).then_some(Held {
        value: a.value,
        certain: a.certain && b.certain,
    })
}

/// Where an access to memory is.
#[derive(Clone, Copy, Debug)]
enum Place {
    Address(u64),
    Stack(u64, i64),
    Unknown,
}

/// What an instruction computes: the value, if it is known, and where in
/// memory it goes, if it does.
type Computes<R> = (Assignment<R>, Option<Held>, Option<Place>);

/// A call, or a jump out of the function.
#[derive(Clone, Copy, Debug)]
struct Transfer {
    at: u64,
    /// Where it goes, if it's known.
    to: Option<Value>,
    is_call: bool,
    conditional: bool,
    /// Whether the instruction after it runs before it goes.
    delayed: bool,
    /// The stack pointer, before it.
    stack: Option<Held>,
    /// The address it returns to.
    next: u64,
}

/// The most blocks a function followed has: more is a generated table of
/// code, or a damaged file's.
const MAX_BLOCKS: usize = 1 << 14;

/// How many times the blocks of a function are gone over at most, on
/// average: each only knows less every time, so this many is never needed
/// but by a hostile file's.
const MAX_ROUNDS: usize = 64;

fn run<I: Assignments>(
    isa: &I,
    input: &Input<'_>,
    convention: &Convention<I::Register>,
) -> Followed {
    let count = usize::from(I::Register::STORAGE_COUNT);
    let blocks = &input.blocks;
    let mut out = Followed {
        whole: input.whole,
        ..Followed::default()
    };
    if blocks.is_empty() || blocks.len() > MAX_BLOCKS {
        out.whole = false;
        return out;
    }
    let machine = Machine {
        isa,
        input,
        convention,
        context: isa.context(input.code, input.address),
        count,
    };
    let mut entry: Vec<Option<State>> = vec![None; blocks.len()];
    entry[0] = Some(machine.start());
    let mut entered = vec![false; blocks.len()];
    for b in blocks {
        for &(to, _) in &b.successors {
            entered[to] = true;
        }
    }
    // (What nothing seen leads to, a landing pad or a case of a `switch`,
    // knows nothing at first.)
    let mut queue: Vec<usize> = vec![0];
    let mut queued = vec![false; blocks.len()];
    for (i, _) in entered.iter().enumerate().skip(1).filter(|(_, e)| !**e) {
        entry[i] = Some(State::unknown(count));
        queue.push(i);
    }
    let mut left = blocks.len().saturating_mul(MAX_ROUNDS);
    loop {
        while let Some(b) = queue.pop() {
            queued[b] = false;
            let Some(mut state) = entry[b].clone() else {
                continue;
            };
            left = left.saturating_sub(1);
            if left == 0 {
                out.whole = false;
                return out;
            }
            machine.block(b, &mut state, None);
            state.doubt();
            for &(to, _) in &blocks[b].successors {
                let changed = match &mut entry[to] {
                    Some(known) => known.meet(&state),
                    unseen => {
                        *unseen = Some(state.clone());
                        true
                    }
                };
                if changed && !std::mem::replace(&mut queued[to], true) {
                    queue.push(to);
                }
            }
        }
        // (A loop only a landing pad or a table's jump leads to.)
        let Some(unseen) = entry.iter().position(Option::is_none) else {
            break;
        };
        entry[unseen] = Some(State::unknown(count));
        queue.push(unseen);
    }
    for (b, state) in entry.into_iter().enumerate() {
        if let Some(mut state) = state {
            machine.block(b, &mut state, Some(&mut out));
        }
    }
    out.addresses.sort_unstable();
    out.addresses.dedup();
    out
}
