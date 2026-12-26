//! One sweep for every instruction set on [`turbonop_isa`]'s interface: the
//! references a function's code makes, found by following constants and
//! addresses through its registers, as the instructions'
//! [`Assignments`] say.
//!
//! A linear sweep, from the code's start to the first instruction that
//! doesn't decode, in address order (not control flow): what a register
//! holds is known from the instruction that set it until one writes it,
//! or a call that may clobber it (the platform's ABI's caller-saved
//! registers) is made.
//!
//! - A direct call's or branch's target is a [`Via::Call`] or
//!   [`Via::Jump`]; an indirect one's, if its register (or the memory it
//!   loads from) is known, too.
//! - A memory access whose base is known (or is the PC: a literal, a
//!   RIP-relative operand) refers to its address: [`Via::Address`]. A GOT
//!   entry's load doesn't: the pointer it loads is followed, and refers
//!   where it's used.
//! - An address computed into a register is a [`Via::AddressOf`] from the
//!   instruction that computed it, reported once something uses it: an
//!   instruction that adds to it (a field's address, a TOC pointer's use)
//!   or reads it otherwise (a pointer stored, passed, or compared), an
//!   overwrite, a call that clobbers it, or the sweep's end. One that a
//!   shift consumes isn't (a 64-bit address MIPS builds in steps: the
//!   address it builds is).
//! - Adding a constant to an address or an upper part (`adrp`'s page,
//!   `auipc`'s, or an absolute one: `lui`'s, a constant whose low 12 bits
//!   are clear, at least 64 KiB) makes an address; adding a multiple of
//!   64 KiB (`addis`), another upper part. A constant otherwise isn't one
//!   (but x86-64's, in non-PIE code: see [`Options::absolute`]).

use turbonop_isa::{
    Assignments, Base, ControlFlow, Delay, FlowKind, MemoryAccess, Register, RegisterSet,
};

use crate::scan::{CodeRef, Held, Part, Via};

/// What a sweep finds besides references, if it is wanted.
#[derive(Default)]
pub(crate) struct Wanted<'o> {
    /// See [`crate::scan_parts`].
    pub parts: Option<&'o mut Vec<Part>>,
    /// See [`crate::scan_held`].
    pub held: Option<&'o mut Vec<Held>>,
}

mod state;
mod values;

pub(crate) use state::Options;
use state::{Control, Kind, Known, Parts, Set, State, read, storage};

/// A function's code, and how it is read.
struct Reader<'a, I: Assignments> {
    isa: &'a I,
    context: I::Context,
    code: &'a [u8],
    address: u64,
    options: &'a Options<'a, I::Register>,
    /// How many storages there are.
    count: usize,
    /// The image's address, if code reaches things from it.
    base_value: Option<u64>,
    /// The storages a call clobbers.
    clobbered: Vec<usize>,
    /// Whether a function may have a base to keep, in the others.
    has_base: bool,
}

/// An instruction, as far as it was read.
struct Step<I: Assignments> {
    pc: u64,
    next: u64,
    flow: ControlFlow,
    /// How it refers to where it goes.
    via: Via,
    /// Its references, at most a few: no allocation per instruction.
    found: [Option<(u64, Via)>; 8],
    /// A GOT entry's pointer it loads, till an assignment has it.
    loaded: Option<u64>,
    /// The registers its accesses are relative to; those its assignments
    /// read, and how.
    bases: I::RegisterSet,
    extended: I::RegisterSet,
    consumed: I::RegisterSet,
    /// What its assignments set.
    assigned: [Option<Set<I::Register>>; 4],
}

impl<I: Assignments> Step<I> {
    /// It refers to `to`.
    #[inline]
    fn found(&mut self, to: u64, via: Via) {
        if let Some(free) = self.found.iter_mut().find(|f| f.is_none()) {
            *free = Some((to, via));
        }
    }
}

/// The references of `code`, at `address`, as `isa` decodes it; and how far
/// it was read: to its end, or the first that doesn't decode.
pub(crate) fn sweep<I: Assignments>(
    isa: &I,
    code: &[u8],
    address: u64,
    options: &Options<'_, I::Register>,
    out: &mut Vec<CodeRef>,
    wanted: Wanted<'_>,
) -> u64 {
    let first = out.len();
    let count = usize::from(I::Register::STORAGE_COUNT);
    let storages = 0..I::Register::STORAGE_COUNT;
    let clobbers = |&s: &u16| {
        let r = I::Register::from_storage(s);
        r.is_some_and(|r| (options.clobbered)(r))
    };
    let reader = Reader {
        isa,
        context: isa.context(code, address),
        code,
        address,
        options,
        count,
        base_value: options.image_base.map(|v| v & options.mask),
        clobbered: storages.filter(clobbers).map(usize::from).collect(),
        has_base: !options.bases.is_empty() || options.pc_base.is_some() || options.base_of_link,
    };
    let mut state = reader.start();
    let end = reader.read(&mut state, out);
    for s in 0..count {
        state.flush(s, out);
    }
    // (Data among its own code isn't another's: a table's start, a
    // literal.)
    let mut k = first;
    while let Some(r) = out.get(k) {
        if isa.data_end(&reader.context, r.to).is_some() {
            out.swap_remove(k);
        } else {
            k += 1;
        }
    }
    // (In address order, as each was made: an address reported when it's
    // used is its computing instruction's.)
    out[first..].sort_by_key(|r| r.from);
    if let Some(held) = wanted.held {
        held.append(&mut state.held);
    }
    if let Some(parts) = wanted.parts {
        parts.append(&mut state.found_parts);
        parts.sort_unstable_by_key(|p| (p.instruction, p.to, p.relative));
        parts.dedup();
    }
    address.wrapping_add(end.min(code.len()) as u64)
}

impl<I: Assignments> Reader<'_, I> {
    /// What is known where the code starts.
    fn start(&self) -> State {
        let mut state = State {
            known: vec![None; self.count],
            pending: vec![None; self.count],
            held_base: vec![false; self.count],
            parts: vec![Parts::default(); self.count],
            found_parts: Vec::new(),
            held: Vec::new(),
        };
        let options = self.options;
        for &(r, value) in options.initial.iter().chain(options.pinned) {
            self.set(&mut state, r, Some(Known::base(value)));
        }
        // (The function's address, where it starts: position-relative.)
        for &(r, _) in options.initial {
            if let Some(s) = self.storage(r) {
                state.parts[s].relative = true;
            }
        }
        state
    }

    /// Reads the code, instruction by instruction: how much of it.
    fn read(&self, state: &mut State, out: &mut Vec<CodeRef>) -> usize {
        let mut control = Control::default();
        let mut at = 0usize;
        while let Some(code) = self.code.get(at..).filter(|c| !c.is_empty()) {
            let pc = self.address.wrapping_add(at as u64);
            if let Some(end) = self.isa.data_end(&self.context, pc) {
                at = usize::try_from(end.wrapping_sub(self.address))
                    .unwrap_or(usize::MAX)
                    .max(at + 1);
                continue;
            }
            let Ok(i) = self.isa.decode(&self.context, code, pc) else {
                match control.resume.filter(|&t| t > pc) {
                    Some(t) => {
                        at = usize::try_from(t - self.address).unwrap_or(usize::MAX);
                        control.resume = None;
                        continue;
                    }
                    None => break,
                }
            };
            let len = I::len(&i).max(1);
            at += len;
            let after = code.get(len..).unwrap_or_default();
            let bytes = &code[..len.min(code.len())];
            self.instruction(state, &mut control, pc, &i, bytes, after, out);
        }
        at
    }

    /// Reads the instruction `i` at `pc`: `bytes`, before `after`.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn instruction(
        &self,
        state: &mut State,
        control: &mut Control<I::Register>,
        pc: u64,
        i: &I::EncodedInstruction,
        bytes: &[u8],
        after: &[u8],
        out: &mut Vec<CodeRef>,
    ) {
        let flow = self.isa.flow(&self.context, i, pc);
        let mut step: Step<I> = Step {
            pc,
            next: pc.wrapping_add(bytes.len() as u64),
            via: if flow.kind == FlowKind::Call {
                Via::Call
            } else {
                Via::Jump
            },
            flow,
            found: [None; 8],
            loaded: None,
            bases: I::RegisterSet::default(),
            extended: I::RegisterSet::default(),
            consumed: I::RegisterSet::default(),
            assigned: [None; 4],
        };
        if let Some(to) = step.flow.direct_target() {
            step.found(to, step.via);
        }
        if let (Some(immediate), Some(bias)) = (self.options.immediate, self.options.absolute)
            && let Some(value) = immediate(bytes)
            && value >= 0x1_0000
        {
            step.found(value.wrapping_sub(bias), Via::AddressOf);
            state.held.push(Held {
                address: self.wrap(value.wrapping_sub(bias)),
                stored: false,
            });
        }
        // Its memory: the access is the reference (and its base, a use).
        for m in self.isa.memory_accesses(&self.context, i, pc) {
            self.access(state, &mut step, &m);
        }
        // What it computes.
        for assignment in self.isa.possible_assignments(&self.context, i, pc) {
            self.assign(state, &mut step, assignment);
        }
        // (One used as it's loaded, as x86's `add rax, [rip + entry]` does.)
        let loaded = step.loaded.map(|to| self.wrap(to)).filter(|&to| to != 0);
        let loaded = loaded.map(|to| (to, Via::AddressOf));
        for (to, via) in loaded.into_iter().chain(step.found.into_iter().flatten()) {
            out.push(CodeRef {
                from: pc,
                to: self.wrap(to),
                via,
            });
        }
        let (reads, writes) = self.isa.register_sets(&self.context, i, pc);
        self.uses(state, &step, reads, writes, out);
        self.sets(state, control, &step, writes);
        self.leaves(state, control, &step, after, out);
    }

    fn wrap(&self, value: u64) -> u64 {
        value & self.options.mask
    }

    /// `r`'s storage, if the sweep tracks it.
    fn storage(&self, r: I::Register) -> Option<usize> {
        storage(r, self.count)
    }

    /// Whether `k` is the image's address.
    #[inline]
    fn holds_base(&self, k: Option<Known>) -> bool {
        self.base_value.is_some()
            && k.is_some_and(|k| {
                matches!(k.kind, Kind::Address | Kind::Object) && Some(k.value) == self.base_value
            })
    }

    #[inline]
    fn set(&self, state: &mut State, r: I::Register, k: Option<Known>) {
        if let Some(s) = self.storage(r) {
            let k = k.map(|k| Known {
                value: self.wrap(k.value),
                ..k
            });
            state.known[s] = k;
            state.held_base[s] |= self.holds_base(k);
        }
    }

    /// Where an access (or a `lea`) is: its base known (an address, or the
    /// image's address in its base or index), or the PC's, or absolute.
    #[inline]
    fn address_of(&self, state: &State, m: &MemoryAccess<I::Register>) -> Option<u64> {
        let displacement = m.displacement;
        let absolute = || {
            self.options
                .absolute
                .filter(|_| displacement >= 0x1_0000)
                .map(|bias| displacement.cast_unsigned().wrapping_sub(bias))
        };
        let index_is_base = || {
            m.index
                .is_some_and(|x| x.shift == 0 && self.holds_base(read(state, x.register)))
        };
        // (The image's address plus a table's offset: none alone.)
        let from_base = |b: u64| (displacement > 0).then(|| b.wrapping_add_signed(displacement));
        // (A register that held the image's address, with an offset
        // past its first page.)
        let held = |r: I::Register| {
            displacement >= 0x1000 && self.storage(r).is_some_and(|s| state.held_base[s])
        };
        let index = m.index.map(|x| x.register);
        match m.base {
            // (32-bit ARM's `[pc, r0]`: r0's distance on, if it's known.)
            Base::Pc => match m.index {
                Some(x) => {
                    let by = read(state, x.register)?.value.wrapping_shl(x.shift.into());
                    Some(displacement.cast_unsigned().wrapping_add(by))
                }
                None => Some(displacement.cast_unsigned()),
            },
            Base::Register(r) => {
                let k = read(state, r).map(|k| match self.options.words {
                    Some(bias) if k.kind == Kind::Word => Known {
                        value: self.wrap(k.value.wrapping_sub(bias)),
                        ..k
                    },
                    _ => k,
                });
                // (Constants are no upper parts of addresses there.)
                let k = k.filter(|k| self.options.words.is_none() || k.kind != Kind::Constant);
                if self.holds_base(k) || held(r) {
                    from_base(self.base_value?)
                } else if let Some(b) = self.base_value.filter(|_| {
                    index_is_base()
                        || index.is_some_and(|x| m.index.is_some_and(|i| i.shift == 0) && held(x))
                }) {
                    from_base(b)
                } else if let Some(k) = k.filter(|k| k.completes()) {
                    // (An array's element, by an index: the array; but
                    // an offset past a page, an image's table's.)
                    match index {
                        Some(_) if self.options.pc_base.is_some() && k.kind == Kind::Base => {
                            Some(k.value.wrapping_add_signed(displacement))
                        }
                        Some(_) if displacement >= 0x1000 => absolute(),
                        Some(_) => Some(k.value),
                        None => Some(k.value.wrapping_add_signed(displacement)),
                    }
                } else {
                    absolute()
                }
            }
            Base::None => {
                // ([index*scale + table], the image's address added
                // after: while a register holds, or held, it.)
                let some_hold = index.is_some() && state.held_base.iter().any(|&h| h);
                match self.base_value.filter(|_| index_is_base() || some_hold) {
                    Some(b) => from_base(b),
                    None => absolute(),
                }
            }
            _ => None,
        }
    }

    /// Where the address `m` computes is, if it is an unknown index plus a
    /// table's offset from the image's address, which a register holds, or
    /// held (a jump may come here), and is added after: `lea rax,
    /// [rax+table-1]`, then `add rax, r8`. (Only of
    /// an address computed: an access of memory has the image's in it.)
    fn offset_from_base(&self, state: &State, m: &MemoryAccess<I::Register>) -> Option<u64> {
        let base = self.base_value?;
        let Base::Register(r) = m.base else {
            return None;
        };
        let index = m.index.map(|x| x.register);
        let unknown = [Some(r), index]
            .into_iter()
            .flatten()
            .all(|r| self.storage(r).is_some() && read(state, r).is_none());
        let held = || state.held_base.iter().any(|&held| held);
        (unknown && m.displacement >= 0x1000 && held())
            .then(|| base.wrapping_add_signed(m.displacement))
    }

    /// What the access `m` refers to.
    fn access(&self, state: &mut State, step: &mut Step<I>, m: &MemoryAccess<I::Register>) {
        // (A segment's, `fs:[rip]`, is a thread's or the system's: no
        // address of the image.)
        if m.access == turbonop_isa::Access::NONE || m.segment.is_some() {
            return;
        }
        let to = self.address_of(state, m);
        // (`[pc, r0]`: r0 is a distance, no address; but it depends on
        // where the code is.)
        if let (Base::Pc, Some(x)) = (m.base, m.index)
            && let Some(s) = self.storage(x.register)
        {
            state.pending[s] = None;
            if let Some(to) = to {
                let parts = Parts {
                    relative: true,
                    ..state.parts[s]
                };
                state.found_parts.extend(parts.of(self.wrap(to)));
            }
        }
        let Some(to) = to else {
            return;
        };
        if let Base::Register(r) = m.base {
            step.bases.insert(r);
            // (Loaded through a GOT entry: below.)
            let got = m.access.reads() && (self.options.got)(self.wrap(to)).is_some();
            // (The address its base holds unreported, itself (a jump
            // table's entries, by an index): that address's
            // reference is the one; and an object's one instruction
            // named, its fields and slots: the object's.)
            let same = self
                .storage(r)
                .and_then(|s| state.pending[s])
                .is_some_and(|p| !p.weak && p.to == self.wrap(to));
            let image_relative = self.base_value.is_some()
                && ((m.displacement >= 0x1000
                    && self.storage(r).is_some_and(|s| state.held_base[s]))
                    || m.index
                        .is_some_and(|x| self.holds_base(read(state, x.register))));
            let object = !image_relative
                && read(state, r)
                    .is_some_and(|k| k.kind == Kind::Object && !self.holds_base(Some(k)));
            if !got && (same || object) {
                return;
            }
        }
        // (How far it is from an ABI's base depends on where both are.)
        if let Base::Register(r) = m.base
            && read(state, r).is_some_and(|k| k.kind == Kind::Base)
        {
            let own = Parts::default().and(step.pc, true);
            state.found_parts.extend(own.of(self.wrap(to)));
        }
        // (A GOT entry's load isn't of the entry: the pointer it loads
        // is followed, and refers where it's used.)
        if m.access.reads()
            && let Some(pointer) = (self.options.got)(self.wrap(to))
        {
            step.loaded = Some(pointer);
            // (Nor is the entry's address, computed to load it, one:
            // the instructions that did hold it, though.)
            if let Base::Register(r) = m.base
                && let Some(s) = self.storage(r)
            {
                let p = state.pending[s].filter(|p| !p.weak && p.to == self.wrap(to));
                if let Some(p) = p {
                    state.pending[s] = None;
                    state.found_parts.extend(p.parts.of(p.to));
                } else if state.known[s].is_some_and(|k| k.kind == Kind::Base) {
                    state.found_parts.extend(state.parts[s].of(self.wrap(to)));
                }
            }
        } else {
            step.found(to, Via::Address);
            if let Base::Register(r) = m.base
                && let Some(s) = self.storage(r)
            {
                let p = state.parts[s];
                state.found_parts.extend(p.of(self.wrap(to)));
            }
        }
    }

    /// Reports what is used of what the instruction reads, and forgets what
    /// it writes.
    fn uses(
        &self,
        state: &mut State,
        step: &Step<I>,
        reads: I::RegisterSet,
        writes: I::RegisterSet,
        out: &mut Vec<CodeRef>,
    ) {
        // What its assignments read: extended (an address used: reported,
        // but a GOT entry's), or consumed (dropped); its bases, used (but
        // a GOT entry's pointer); anything else it reads, used.
        let used = step.extended.union(&step.bases).difference(&step.consumed);
        for s in reads.intersection(&step.consumed).storages() {
            if let Some(p) = state.pending.get_mut(usize::from(s)) {
                *p = None;
            }
        }
        for s in reads.intersection(&used).storages() {
            if usize::from(s) < self.count {
                state.flush_strong(usize::from(s), out);
            }
        }
        for s in reads
            .difference(&used)
            .difference(&step.consumed)
            .storages()
        {
            if usize::from(s) < self.count {
                state.flush(usize::from(s), out);
            }
        }
        // What it writes no longer holds what it did (but what it set).
        for s in writes.storages() {
            let k = usize::from(s);
            if k < self.count {
                state.flush(k, out);
                state.known[k] = None;
            }
        }
    }

    /// Sets what the instruction's assignments do.
    fn sets(
        &self,
        state: &mut State,
        control: &mut Control<I::Register>,
        step: &Step<I>,
        writes: I::RegisterSet,
    ) {
        for (r, v, pending, parts) in step.assigned.into_iter().flatten() {
            let linked = self.options.base_of_link
                && parts.relative
                && v.is_some_and(|k| k.kind == Kind::Address)
                && !(self.options.clobbered)(r);
            let base = linked
                || self
                    .options
                    .bases
                    .iter()
                    .any(|b| b.storage() == r.storage());
            let pending = pending.filter(|_| !linked);
            let v = v.map(|k| {
                if base {
                    Known {
                        kind: Kind::Base,
                        ..k
                    }
                } else {
                    k
                }
            });
            self.set(state, r, v);
            if let Some(s) = self.storage(r) {
                state.pending[s] = pending;
                state.parts[s] = parts;
            }
            let from_position = self.options.pc_base.is_some();
            if let Some(k) = v.filter(|k| base || from_position && k.kind == Kind::Base) {
                // (Computing it is no reference, but what it's made of
                // depends on where the code is.)
                let own = parts.and(step.pc, true);
                state.found_parts.extend(own.of(self.wrap(k.value)));
                // (A copy isn't kept for the one it's of.)
                let copy = control
                    .position
                    .is_some_and(|(p, of)| of == k && !(self.options.clobbered)(p));
                if from_position && !copy {
                    control.position = Some((r, k));
                }
            }
        }
        if self.has_base {
            for s in writes.storages().map(usize::from) {
                let pinned = |s| {
                    let mut all = self.options.pinned.iter();
                    all.any(|p| self.storage(p.0) == Some(s))
                };
                if s < self.count && !self.clobbered.contains(&s) && !pinned(s) {
                    control.keeps.write(s, state.known[s], state.parts[s]);
                }
            }
        }
        if let Some((r, at)) = control.popped.take() {
            let k = Known::base(at);
            self.set(state, r, Some(k));
            control.position = Some((r, k));
        }
        // (Pinned registers are what they are, whatever set them.)
        for &(r, v) in self.options.pinned {
            self.set(state, r, Some(Known::base(v)));
            if let Some(s) = self.storage(r) {
                state.pending[s] = None;
            }
        }
    }

    /// What is known past the instruction, by where control goes.
    fn leaves(
        &self,
        state: &mut State,
        control: &mut Control<I::Register>,
        step: &Step<I>,
        after: &[u8],
        out: &mut Vec<CodeRef>,
    ) {
        if control.clobber_next {
            self.forget(state, out);
            control.clobber_next = false;
        }
        if control.forget_next {
            self.forget_all(state, control, out);
            control.keeps.restore(state);
            control.forget_next = false;
        }
        if control.restore_next {
            control.keeps.restore(state);
            control.restore_next = false;
        }
        // (Not past a jump: compilers hoist what the code it jumps to
        // uses.)
        if !step.flow.falls_through() && matches!(step.flow.kind, FlowKind::Return | FlowKind::Trap)
        {
            if step.flow.delay == Delay::None {
                self.forget_all(state, control, out);
                control.keeps.restore(state);
            } else {
                control.forget_next = true;
            }
        } else if step.flow.kind != FlowKind::Next && step.flow.direct_target() != Some(step.next) {
            // (A jump out of the function leaves it, as a return does.)
            let end = self.address.wrapping_add(self.code.len() as u64);
            let out_of_it = |t: u64| !(self.address..end).contains(&t);
            if step.flow.falls_through() || !step.flow.direct_target().is_some_and(out_of_it) {
                control.keeps.branch();
            } else if step.flow.delay == Delay::None {
                control.keeps.restore(state);
            } else {
                control.restore_next = true;
            }
        }
        // (A call of the next instruction, `bcl 20, 31, .+4`, reads the PC:
        // nothing's called.)
        if step.flow.kind == FlowKind::Call && step.flow.direct_target() != Some(step.next) {
            if step.flow.delay == Delay::None {
                self.forget(state, out);
            } else {
                control.clobber_next = true;
            }
            // (A call just past itself, over a literal: on, after it.)
            control.resume = step
                .flow
                .direct_target()
                .filter(|&t| t > step.pc && t - step.pc <= 16);
        }
        if step.flow.kind == FlowKind::Call
            && let (Some(base), Some(target)) = (self.options.pc_base, step.flow.direct_target())
            && let Some((r, pop)) = base(target, step.next, after)
        {
            if pop {
                control.popped = Some((r, step.next));
            } else {
                let k = Known::base(step.next);
                self.set(state, r, Some(k));
                control.position = Some((r, k));
            }
        }
    }

    /// A call clobbers the caller-saved registers, once its delay slot has
    /// run; but one holding the image's address.
    fn forget(&self, state: &mut State, out: &mut Vec<CodeRef>) {
        for &s in &self.clobbered {
            if !self.holds_base(state.known[s]) {
                state.flush(s, out);
                state.known[s] = None;
            }
        }
    }

    /// Past a return or a trap, code is reached from elsewhere (a cold
    /// block's branch, a funclet): what registers held is unknown but the
    /// ABI's.
    fn forget_all(
        &self,
        state: &mut State,
        control: &Control<I::Register>,
        out: &mut Vec<CodeRef>,
    ) {
        for s in 0..self.count {
            state.flush(s, out);
            state.known[s] = None;
        }
        // (The GOT's address, in a register calls keep, is the
        // function's.)
        if let Some((r, k)) = control.position.filter(|p| !(self.options.clobbered)(p.0)) {
            self.set(state, r, Some(k));
        }
        for &(r, v) in self.options.initial.iter().chain(self.options.pinned) {
            if self
                .options
                .pinned
                .iter()
                .any(|&(p, _)| p.storage() == r.storage())
                || self
                    .options
                    .bases
                    .iter()
                    .any(|b| b.storage() == r.storage())
            {
                self.set(state, r, Some(Known::base(v)));
            }
        }
    }
}
