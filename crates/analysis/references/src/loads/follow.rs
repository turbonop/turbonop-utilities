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
    Assignment, Assignments, Base, BinaryOperator, Destination, FlowKind, MemoryAccess, Register,
    RegisterSet, Term, Update, Value as Computed,
};
use turbonop_isa_any::AnyIsa;
use turbonop_isa_code::{Flow, Mode};

/// `ebx`'s number.
const EBX: usize = 3;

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
    /// Where 32-bit x86's `ebx` points when the code at `address` runs, if
    /// that is a stub that takes it to (the global offset table).
    fn global(&self, _address: u64) -> Option<u64> {
        None
    }
}

/// The registers calls use, by an instruction set and its platform.
struct Convention<R> {
    /// Those of the first arguments; none: they are on the stack.
    arguments: Vec<R>,
    /// Whether a call may change it.
    clobbered: fn(R) -> bool,
    /// The result's.
    result: R,
    stack: R,
    /// The width of an address, in bytes.
    width: u32,
    /// 32-bit x86: a call may take its arguments off the stack.
    pops: bool,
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
    )
}

/// The calls of the function `code`, at `address`. `windows`: the platform
/// passes arguments as Windows does. `entries`: where code apart from it
/// jumps into it. Nothing, if [`reads`] isn't so.
pub(super) fn follow(
    arch: Arch,
    mode: Mode,
    windows: bool,
    code: &[u8],
    address: u64,
    entries: &[u64],
    memory: &dyn Memory,
) -> Followed {
    if !reads(arch) {
        return Followed::default();
    }
    let width = if matches!(arch, Arch::X86 | Arch::RiscV32 | Arch::LoongArch32) {
        4
    } else {
        8
    };
    let (flows, stop) = turbonop_isa_code::sweep_in(arch, mode, code, address);
    let input = Input {
        code,
        address,
        entries,
        memory,
        blocks: blocks(&flows),
        flows: &flows,
        whole: stop.is_none(),
    };
    match turbonop_isa_code::isa(arch, mode, address) {
        Some(AnyIsa::X86(isa)) => {
            use turbonop_x86::{Register, RegisterClass};
            let wide = width == 8;
            let class = if wide {
                RegisterClass::Gpr64
            } else {
                RegisterClass::Gpr32
            };
            let general = |n: u8| Register::new(class, n);
            let arguments: &[u8] = match (wide, windows) {
                (false, _) => &[],
                // (rcx, rdx, r8, r9; rdi, rsi, rdx, rcx.)
                (true, true) => &[1, 2, 8, 9],
                (true, false) => &[7, 6, 2, 1],
            };
            let convention = Convention {
                arguments: arguments.iter().map(|&n| general(n)).collect(),
                // (rbx, rbp, r12 to r15 live through a call everywhere, and
                // rsp; rsi and rdi, on Windows and on 32-bit x86.)
                clobbered: if wide && !windows {
                    |r: Register| !matches!(r.full().index(), 3 | 4 | 5 | 12..=15) || !is_gpr(r)
                } else {
                    |r: Register| !matches!(r.full().index(), 3..=7 | 12..=15) || !is_gpr(r)
                },
                result: general(0),
                stack: general(4),
                width,
                pops: !wide,
            };
            run(&isa, &input, &convention)
        }
        Some(AnyIsa::Arm64(isa)) => {
            use turbonop_arm64::Register;
            let convention = Convention {
                arguments: (0..4).map(Register::X).collect(),
                clobbered: |r| {
                    !matches!(
                        r,
                        Register::X(19..=29) | Register::W(19..=29) | Register::Sp | Register::Wsp
                    )
                },
                result: Register::X(0),
                stack: Register::Sp,
                width,
                pops: false,
            };
            run(&isa, &input, &convention)
        }
        Some(AnyIsa::RiscV(isa)) => {
            use turbonop_riscv::Register;
            let convention = Convention {
                arguments: (10..14).map(Register::X).collect(),
                clobbered: |r| !matches!(r, Register::X(2..=4 | 8 | 9 | 18..=27)),
                result: Register::X(10),
                stack: Register::X(2),
                width,
                pops: false,
            };
            run(&isa, &input, &convention)
        }
        Some(AnyIsa::LoongArch(isa)) => {
            use turbonop_loongarch::Register;
            let convention = Convention {
                arguments: (4..8).map(Register::R).collect(),
                clobbered: |r| !matches!(r, Register::R(2 | 3 | 21..=31)),
                result: Register::R(4),
                stack: Register::R(3),
                width,
                pops: false,
            };
            run(&isa, &input, &convention)
        }
        _ => Followed::default(),
    }
}

fn is_gpr(r: turbonop_x86::Register) -> bool {
    use turbonop_x86::RegisterClass as C;
    matches!(
        r.class(),
        C::Gpr8 | C::Gpr8High | C::Gpr16 | C::Gpr32 | C::Gpr64
    )
}

/// A function to follow.
struct Input<'a> {
    code: &'a [u8],
    address: u64,
    entries: &'a [u64],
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
    let mut out = Followed::default();
    out.whole = input.whole;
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

/// A function's code, and how it is read.
struct Machine<'a, I: Assignments> {
    isa: &'a I,
    input: &'a Input<'a>,
    convention: &'a Convention<I::Register>,
    context: I::Context,
    count: usize,
}

impl<I: Assignments> Machine<'_, I> {
    /// What is known where the function starts: its arguments, and where
    /// its stack is.
    fn start(&self) -> State {
        let c = self.convention;
        let mut state = State::unknown(self.count);
        let certain = |value| Held {
            value,
            certain: true,
        };
        for (n, r) in (0u8..).zip(&c.arguments) {
            self.set(&mut state, *r, Some(certain(Value::Argument(n))));
        }
        if c.arguments.is_empty() {
            for n in 0..ARGUMENTS as u8 {
                let at = i64::from(c.width) * (i64::from(n) + 1);
                let held = certain(Value::Argument(n));
                state.slots.insert((0, at), (c.width, held));
            }
        }
        self.set(&mut state, c.stack, Some(certain(Value::Stack(0, 0))));
        if c.pops
            && let Some(at) = self.input.memory.global(self.input.address)
        {
            state.registers[EBX] = Some(certain(Value::Address(at)));
        }
        state
    }

    fn storage(&self, r: I::Register) -> Option<usize> {
        r.storage().map(usize::from).filter(|&s| s < self.count)
    }

    fn mask(&self, v: u64) -> u64 {
        if self.convention.width == 4 {
            v & 0xFFFF_FFFF
        } else {
            v
        }
    }

    fn read(&self, state: &State, r: I::Register) -> Option<Held> {
        let held = state.registers[self.storage(r)?]?;
        let bits = r.bits();
        if bits.offset != 0 {
            return None;
        }
        self.narrowed(held, bits.width)
    }

    /// The low `width` bits of a value: a constant's; an address's, if it's
    /// all of it.
    fn narrowed(&self, held: Held, width: u32) -> Option<Held> {
        if width >= self.convention.width * 8 {
            return Some(held);
        }
        match held.value {
            Value::Constant(v) if width < 64 => Some(Held {
                value: Value::Constant(v & ((1u64 << width) - 1)),
                ..held
            }),
            // (Flags, which are 32 bits, passed on: `mov r8d, edx`.)
            Value::Argument(_) if width == 32 => Some(held),
            _ => None,
        }
    }

    /// Puts a value in a register, whose other bits it clears. (One narrower
    /// than 32 bits doesn't clear them: what it holds isn't known then.)
    fn set(&self, state: &mut State, r: I::Register, held: Option<Held>) {
        let Some(s) = self.storage(r) else { return };
        let bits = r.bits();
        state.registers[s] = held
            .filter(|_| bits.offset == 0 && bits.width >= 32)
            .and_then(|h| self.narrowed(h, bits.width))
            .map(|h| match h.value {
                Value::Constant(v) => Held {
                    value: Value::Constant(self.mask(v)),
                    ..h
                },
                _ => h,
            });
    }

    fn term(&self, state: &State, t: Term<I::Register>) -> Option<Held> {
        let value = match t {
            Term::Register(r) => return self.read(state, r),
            Term::Constant(c) => Value::Constant(self.mask(c.cast_unsigned())),
            Term::Address(a) | Term::UpperPart(a) => Value::Address(a),
        };
        Some(Held {
            value,
            certain: true,
        })
    }

    /// The address a memory operand names, and whether that is certain.
    fn address_of(&self, state: &State, m: &MemoryAccess<I::Register>) -> Option<Held> {
        if m.segment.is_some() || m.vector_length_units {
            return None;
        }
        let displacement = m.displacement.cast_unsigned();
        let base = match m.base {
            Base::None => Held {
                value: Value::Constant(0),
                certain: true,
            },
            Base::Pc => {
                return m.index.is_none().then_some(Held {
                    value: Value::Address(displacement),
                    certain: true,
                });
            }
            Base::Register(r) => self.read(state, r)?,
            _ => return None,
        };
        let index = match m.index {
            None => 0,
            Some(x) => match self.read(state, x.register)?.value {
                Value::Constant(v) if x.extend == turbonop_isa::Extend::None => {
                    v.checked_shl(u32::from(x.shift))?
                }
                _ => return None,
            },
        };
        self.binary(
            BinaryOperator::Add,
            base,
            Held {
                value: Value::Constant(displacement.wrapping_add(index)),
                certain: true,
            },
        )
    }

    /// The table an access is of, by an index that isn't known.
    fn indexed(&self, state: &State, m: &MemoryAccess<I::Register>) -> Option<u64> {
        if m.segment.is_some() || (m.index.is_none() && self.convention.width == 8) {
            return None;
        }
        let displacement = self.mask(m.displacement.cast_unsigned());
        let base = match m.base {
            Base::Register(r) => self.read(state, r).map(|h| h.value),
            Base::None => None,
            _ => return None,
        };
        match base {
            Some(Value::Address(a)) => Some(a.wrapping_add(displacement)),
            // (32-bit x86's: a register scaled may be either.)
            None if (0x1000..0x8000_0000).contains(&displacement) => {
                Some(self.input.memory.address(displacement))
            }
            _ => None,
        }
    }

    fn place(&self, state: &State, m: &MemoryAccess<I::Register>) -> Place {
        match self.address_of(state, m).map(|h| h.value) {
            Some(Value::Address(a)) => Place::Address(a),
            Some(Value::Constant(c)) => Place::Address(self.input.memory.address(self.mask(c))),
            Some(Value::Stack(base, at)) => Place::Stack(base, at),
            _ => Place::Unknown,
        }
    }

    fn binary(&self, op: BinaryOperator, a: Held, b: Held) -> Option<Held> {
        use BinaryOperator as B;
        let value = match (op, a.value, b.value) {
            (op, Value::Constant(x), Value::Constant(y)) => {
                let shift = u32::try_from(y).unwrap_or(64);
                Value::Constant(self.mask(match op {
                    B::Add => x.wrapping_add(y),
                    B::Subtract => x.wrapping_sub(y),
                    B::And => x & y,
                    B::Or => x | y,
                    B::Xor => x ^ y,
                    B::ShiftLeft => x.checked_shl(shift)?,
                    B::ShiftRightLogical => x.checked_shr(shift)?,
                    B::Multiply => x.wrapping_mul(y),
                    _ => return None,
                }))
            }
            (B::Add, Value::Address(x), Value::Constant(y))
            | (B::Add, Value::Constant(y), Value::Address(x)) => {
                Value::Address(self.mask(x.wrapping_add(y)))
            }
            (B::Subtract, Value::Address(x), Value::Constant(y)) => {
                Value::Address(self.mask(x.wrapping_sub(y)))
            }
            // (Zero added: a copy.)
            (B::Add | B::Or | B::Subtract, v, Value::Constant(0))
            | (B::Add | B::Or, Value::Constant(0), v) => v,
            (B::Add, Value::Stack(base, at), Value::Constant(y))
            | (B::Add, Value::Constant(y), Value::Stack(base, at)) => {
                Value::Stack(base, at.checked_add(self.signed(y))?)
            }
            (B::Subtract, Value::Stack(base, at), Value::Constant(y)) => {
                Value::Stack(base, at.checked_sub(self.signed(y))?)
            }
            _ => return None,
        };
        Some(Held {
            value,
            certain: a.certain && b.certain,
        })
    }

    /// An address-sized constant as a signed one.
    fn signed(&self, v: u64) -> i64 {
        if self.convention.width == 4 {
            i64::from((v as u32).cast_signed())
        } else {
            v.cast_signed()
        }
    }

    /// What is loaded, `size` bytes of it.
    fn loaded(&self, state: &State, m: &MemoryAccess<I::Register>, size: u32) -> Option<Held> {
        let at = self.address_of(state, m)?;
        match self.place(state, m) {
            Place::Address(a) => Some(Held {
                value: self.input.memory.load(a, size)?,
                ..at
            }),
            Place::Stack(base, at) => state
                .slots
                .get(&(base, at))
                .filter(|(n, _)| *n == size)
                .map(|(_, h)| *h),
            Place::Unknown => None,
        }
    }

    fn computed(&self, state: &State, a: &Assignment<I::Register>) -> Option<Held> {
        let held = match a.value {
            Computed::Term(t) => self.term(state, t),
            Computed::Binary(op, x, y) => {
                self.binary(op, self.term(state, x)?, self.term(state, y)?)
            }
            Computed::AddressOf(m) => self.address_of(state, &m),
            Computed::Load(m) => {
                // (A decoder that doesn't say lists only whole loads: a
                // register's worth, or what is then extended.)
                let whole = match a.destination {
                    Destination::Register(r) => r.bits().width / 8,
                    _ => self.convention.width,
                };
                let whole = a
                    .sign_extended_from
                    .map_or(whole, |bits| u32::from(bits) / 8);
                self.loaded(state, &m, m.size.unwrap_or(whole))
            }
        }?;
        match (a.sign_extended_from, held.value) {
            (Some(bits @ 1..=63), Value::Constant(v)) => {
                let shift = 64 - u32::from(bits);
                let v = ((v << shift).cast_signed() >> shift).cast_unsigned();
                Some(Held {
                    value: Value::Constant(self.mask(v)),
                    ..held
                })
            }
            (Some(bits), _) if u32::from(bits) < self.convention.width * 8 => None,
            _ => Some(held),
        }
    }

    /// Goes through block `b` from `state`; its calls and addresses go to
    /// `out`, if there is one.
    fn block(&self, b: usize, state: &mut State, mut out: Option<&mut Followed>) {
        let block = &self.input.blocks[b];
        let flows = &self.input.flows[block.first..][..block.count];
        for f in flows {
            if f.address != self.input.address && self.input.entries.contains(&f.address) {
                *state = State::unknown(self.count);
            }
            let offset = f.address.wrapping_sub(self.input.address);
            let Some(bytes) = usize::try_from(offset)
                .ok()
                .and_then(|o| self.input.code.get(o..))
            else {
                return;
            };
            let Ok(i) = self.isa.decode(&self.context, bytes, f.address) else {
                return;
            };
            self.step(&i, f, state, out.as_deref_mut());
        }
    }

    /// One instruction.
    fn step(
        &self,
        i: &I::EncodedInstruction,
        f: &turbonop_isa_code::InstructionFlow,
        state: &mut State,
        out: Option<&mut Followed>,
    ) {
        let (isa, cx, pc) = (self.isa, &self.context, f.address);
        let c = self.convention;
        let is_call = isa.flow(cx, i, pc).kind == FlowKind::Call;
        // (A push where the stack isn't known to be: from here on, it is.)
        if self.read(state, c.stack).is_none() {
            let held = Held {
                value: Value::Stack(pc, 0),
                certain: true,
            };
            self.set(state, c.stack, Some(held));
        }
        // What it computes, from what was.
        let assignments: Vec<(Assignment<I::Register>, Option<Held>)> = isa
            .assignments(cx, i, pc)
            .map(|a| (a, self.computed(state, &a)))
            .collect();
        let to = f.target.map(Value::Address).or_else(|| {
            assignments
                .iter()
                .find(|(a, _)| a.destination == Destination::Pc)
                .and_then(|(_, h)| h.map(|h| h.value))
        });
        if let Some(out) = out {
            let end = self
                .input
                .address
                .saturating_add(self.input.code.len() as u64);
            let own = self.input.address..end;
            let known = assignments.iter().filter_map(|(a, h)| {
                match (a.destination, h.as_ref()?.value) {
                    (Destination::Pc, _) => None,
                    // (A page: the address is what is added to it.)
                    _ if matches!(a.value, Computed::Term(Term::UpperPart(_))) => None,
                    (_, Value::Address(a)) => Some(a),
                    (_, Value::Constant(c)) if c >= 0x1000 => Some(self.input.memory.address(c)),
                    _ => None,
                }
            });
            // (And the tables it indexes, by an address that is in the
            // instruction, or that and the image's.)
            let indexed = isa
                .memory_accesses(cx, i, pc)
                .filter_map(|m| self.indexed(state, &m));
            let all = known.chain(indexed);
            out.addresses.extend(all.filter(|a| !own.contains(a)));
            let leaves = f.flow == Flow::Jump && f.target.is_none_or(|t| !own.contains(&t));
            out.jumps |= leaves && to.is_none();
            if is_call || leaves {
                out.sites.extend(to.map(|to| Site {
                    at: pc,
                    to,
                    arguments: self.arguments(state, is_call),
                }));
            }
        }
        // What it writes, whether or not what is known.
        let (_, written) = isa.register_sets(cx, i, pc);
        let stack = self.read(state, c.stack);
        let mut moved = None;
        let mut writes: Vec<(Place, Option<u32>)> = Vec::new();
        let mut updated: Vec<(I::Register, Option<Held>)> = Vec::new();
        for m in isa.memory_accesses(cx, i, pc) {
            if m.access.may_write() {
                writes.push((self.place(state, &m), m.size));
            }
            if let Base::Register(r) = m.base {
                let by = match m.update {
                    Update::None => None,
                    Update::Pre => Some(m.displacement),
                    Update::Post(turbonop_isa::Offset::Immediate(n)) => Some(n),
                    Update::Post(turbonop_isa::Offset::Register(_)) => None,
                };
                if let (Some(by), Some(held)) = (by, self.read(state, r)) {
                    let by = Held {
                        value: Value::Constant(self.mask(by.cast_unsigned())),
                        certain: true,
                    };
                    updated.push((r, self.binary(BinaryOperator::Add, held, by)));
                }
                // (x86's `push` and `pop`, whose moving of the stack isn't
                // listed.)
                if m.implicit && r.storage() == c.stack.storage() && m.index.is_none() {
                    moved = Some(if m.access.writes() {
                        m.displacement
                    } else {
                        i64::from(m.size.unwrap_or(c.width))
                    });
                }
            }
        }
        for s in 0..self.count {
            let r = u16::try_from(s).ok().and_then(I::Register::from_storage);
            if r.is_some_and(|r| written.contains(r)) {
                state.registers[s] = None;
            }
        }
        for (place, size) in writes {
            state.wrote(place, size);
        }
        if let (Some(by), Some(held), false) = (moved, stack, is_call) {
            let by = Held {
                value: Value::Constant(self.mask(by.cast_unsigned())),
                certain: true,
            };
            updated.push((c.stack, self.binary(BinaryOperator::Add, held, by)));
        }
        for (r, held) in updated {
            self.set(state, r, held);
        }
        for (a, held) in &assignments {
            match a.destination {
                Destination::Register(r) => self.set(state, r, *held),
                Destination::Memory(m) => {
                    // (Its place is as the registers were.)
                    let at = self.store_place(stack, &m, state);
                    let size = m.size.or(match a.value {
                        Computed::Term(Term::Register(r)) => Some(r.bits().width / 8),
                        _ => None,
                    });
                    if let (Some(Place::Stack(base, at)), Some(held), Some(size)) = (at, held, size)
                    {
                        state.slots.insert((base, at), (size, *held));
                    }
                }
                Destination::Pc => {}
            }
        }
        if is_call {
            self.called(state, stack, pc, f, to);
        }
    }

    /// Where a store is: by the stack pointer as it was, or a register the
    /// instruction doesn't change.
    fn store_place(
        &self,
        stack: Option<Held>,
        m: &MemoryAccess<I::Register>,
        state: &State,
    ) -> Option<Place> {
        let Base::Register(r) = m.base else {
            return None;
        };
        if r.storage() != self.convention.stack.storage() {
            return (m.update == Update::None).then(|| self.place(state, m));
        }
        if m.index.is_some() {
            return None;
        }
        match stack?.value {
            Value::Stack(base, at) => {
                let by = match m.update {
                    Update::Post(_) => 0,
                    _ => m.displacement,
                };
                Some(Place::Stack(base, at.checked_add(by)?))
            }
            _ => None,
        }
    }

    /// The first arguments, at a call or at a jump to another function.
    fn arguments(&self, state: &State, is_call: bool) -> [Option<Held>; ARGUMENTS] {
        let c = self.convention;
        std::array::from_fn(|n| {
            if let Some(&r) = c.arguments.get(n) {
                return self.read(state, r);
            }
            let Value::Stack(base, at) = self.read(state, c.stack)?.value else {
                return None;
            };
            // (Past the return address, at a jump.)
            let n = n as i64 + i64::from(!is_call);
            let at = at.checked_add(n * i64::from(c.width))?;
            let (size, held) = state.slots.get(&(base, at))?;
            (*size == c.width).then_some(*held)
        })
    }

    /// What is known after a call.
    fn called(
        &self,
        state: &mut State,
        stack: Option<Held>,
        pc: u64,
        f: &turbonop_isa_code::InstructionFlow,
        to: Option<Value>,
    ) {
        let c = self.convention;
        // (A call of the next instruction, to pop where it is: 32-bit x86's
        // position-independent code. It only pushes the address.)
        if c.pops
            && to == Some(Value::Address(f.end()))
            && let Some(Held {
                value: Value::Stack(base, at),
                certain,
            }) = stack
        {
            let at = at.wrapping_sub(i64::from(c.width));
            let held = |value| Held { value, certain };
            let next = held(Value::Address(f.end()));
            state.slots.insert((base, at), (c.width, next));
            self.set(state, c.stack, Some(held(Value::Stack(base, at))));
            return;
        }
        for s in 0..self.count {
            let r = u16::try_from(s).ok().and_then(I::Register::from_storage);
            if r.is_none_or(|r| (c.clobbered)(r)) {
                state.registers[s] = None;
            }
        }
        state.slots.clear();
        state.doubt();
        // (32-bit x86: the function called may have taken its arguments off
        // the stack, or not.)
        let stack = if c.pops {
            Some(Held {
                value: Value::Stack(pc, 0),
                certain: true,
            })
        } else {
            stack
        };
        self.set(state, c.stack, stack);
        // (32-bit x86's position-independent code: a function that only
        // returns its return address, in a register.)
        if c.pops
            && let Some(Value::Address(to)) = to
            && let [0x8B, modrm, 0x24, 0xC3, ..] = *self.input.memory.code(to)
            && modrm & 0xC7 == 0x04
        {
            let next = Held {
                value: Value::Address(f.end()),
                certain: true,
            };
            state.registers[usize::from(modrm >> 3)] = Some(next);
            return;
        }
        let result = Held {
            value: Value::Result(pc),
            certain: true,
        };
        self.set(state, c.result, Some(result));
    }
}
