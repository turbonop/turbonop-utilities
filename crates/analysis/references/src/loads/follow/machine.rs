//! What each instruction does to what is known, on any instruction set.

use super::*;

/// A function's code, and how it is read.
pub(super) struct Machine<'a, I: Assignments> {
    pub(super) isa: &'a I,
    pub(super) input: &'a Input<'a>,
    pub(super) convention: &'a Convention<I::Register>,
    pub(super) context: I::Context,
    pub(super) count: usize,
}

impl<I: Assignments> Machine<'_, I> {
    /// What is known where the function starts: its arguments, and where
    /// its stack is.
    pub(super) fn start(&self) -> State {
        let c = self.convention;
        let mut state = State::unknown(self.count);
        let certain = |value| Held {
            value,
            certain: true,
        };
        for (n, r) in (0u8..).zip(&c.arguments) {
            self.set(&mut state, *r, Some(certain(Value::Argument(n))));
        }
        for &(r, v) in &c.initial {
            self.set(&mut state, r, Some(certain(Value::Address(v))));
        }
        if c.arguments.is_empty() {
            for n in 0..ARGUMENTS as u8 {
                let at = i64::from(c.width) * (i64::from(n) + 1);
                let held = certain(Value::Argument(n));
                state.slots.insert((0, at), (c.width, held));
            }
        }
        self.set(&mut state, c.stack, Some(certain(Value::Stack(0, 0))));
        if let (Some(r), Some(at)) = (c.stubs, self.input.base) {
            self.set(&mut state, r, Some(certain(Value::Address(at))));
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
        let pinned = self.convention.pinned.iter();
        if let Some(&(_, v)) = pinned.clone().find(|p| p.0.storage() == r.storage()) {
            return Some(Held {
                value: Value::Address(v),
                certain: true,
            });
        }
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
        let displacement = match m.base {
            Base::Pc => m.displacement.cast_unsigned(),
            _ => self.mask(m.displacement.cast_unsigned()),
        };
        let base = match m.base {
            Base::None => Held {
                value: Value::Constant(0),
                certain: true,
            },
            Base::Pc => Held {
                value: Value::Address(displacement),
                certain: true,
            },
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
        let displacement = if m.base == Base::Pc { 0 } else { displacement };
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
            None if self.convention.pops && (0x1000..0x8000_0000).contains(&displacement) => {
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
            Computed::Insert {
                into,
                value,
                offset,
                width,
            } => {
                let (x, y) = (self.term(state, into)?, self.term(state, value)?);
                let (Value::Constant(old), Value::Constant(new)) = (x.value, y.value) else {
                    return None;
                };
                let bits = !(u64::MAX << width.min(63)) << offset.min(63);
                Some(Held {
                    value: Value::Constant(old & !bits | new << offset.min(63) & bits),
                    certain: x.certain && y.certain,
                })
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
    pub(super) fn block(&self, b: usize, state: &mut State, mut out: Option<&mut Followed>) {
        let block = &self.input.blocks[b];
        let flows = &self.input.flows[block.first..][..block.count];
        // (A call or a jump whose delay slot's instruction is next.)
        let mut delayed = None::<Transfer>;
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
            let transfer = self.step(&i, f, state, out.as_deref_mut());
            if let Some(mut t) = delayed.take() {
                t.next = f.end();
                self.site(&t, state, out.as_deref_mut());
                self.called(state, &t);
            }
            match transfer {
                Some(t) if t.delayed => delayed = Some(t),
                Some(t) => self.called(state, &t),
                None => {}
            }
        }
    }

    /// The function's own code.
    fn own(&self) -> std::ops::Range<u64> {
        let size = self.input.code.len() as u64;
        self.input.address..self.input.address.saturating_add(size)
    }

    /// Where the call or jump `i` goes, if it's one that may leave the
    /// function.
    fn transfer(
        &self,
        i: &I::EncodedInstruction,
        f: &turbonop_isa_code::InstructionFlow,
        state: &State,
    ) -> Option<Transfer> {
        let (isa, cx, pc) = (self.isa, &self.context, f.address);
        let c = self.convention;
        let flow = isa.flow(cx, i, pc);
        let is_call = flow.kind == FlowKind::Call;
        let target = flow.direct_target();
        let leaves =
            Flow::of(flow) == Flow::Jump && target.is_none_or(|t| !self.own().contains(&t));
        if !is_call && !leaves {
            return None;
        }
        let to = target.map(Value::Address).or_else(|| {
            isa.possible_assignments(cx, i, pc)
                .find(|a| a.destination == Destination::Pc)
                .and_then(|a| self.computed(state, &a))
                .map(|h| match h.value {
                    Value::Constant(v) if c.low_bit => Value::Address(self.input.memory.address(v)),
                    v => v,
                })
        });
        let to = to.map(|to| match to {
            Value::Address(a) if c.low_bit => Value::Address(a & !1),
            to => to,
        });
        Some(Transfer {
            at: pc,
            to,
            is_call,
            conditional: flow.conditional,
            delayed: flow.delay != Delay::None,
            stack: self.read(state, c.stack),
            next: f.end(),
        })
    }

    /// Records a call, or a jump to another function, as `state` was when it
    /// was made.
    fn site(&self, t: &Transfer, state: &State, out: Option<&mut Followed>) {
        let Some(out) = out else { return };
        out.jumps |= !t.is_call && t.to.is_none();
        out.sites.extend(t.to.map(|to| {
            Site {
                at: t.at,
                to,
                arguments: self.arguments(state, t.is_call),
                base: self
                    .convention
                    .stubs
                    .and_then(|r| match self.read(state, r)?.value {
                        Value::Address(a) => Some(a),
                        _ => None,
                    }),
            }
        }));
    }

    /// One instruction; the call or jump it is, if it leaves the function.
    fn step(
        &self,
        i: &I::EncodedInstruction,
        f: &turbonop_isa_code::InstructionFlow,
        state: &mut State,
        mut out: Option<&mut Followed>,
    ) -> Option<Transfer> {
        let (isa, cx, pc) = (self.isa, &self.context, f.address);
        let c = self.convention;
        // (A push where the stack isn't known to be: from here on, it is.)
        if self.read(state, c.stack).is_none() {
            let held = Held {
                value: Value::Stack(pc, 0),
                certain: true,
            };
            self.set(state, c.stack, Some(held));
        }
        let transfer = self.transfer(i, f, state);
        // What it computes, from what was; and where it stores it.
        let assignments: Vec<Computes<I::Register>> = isa
            .assignments(cx, i, pc)
            .map(|a| {
                let place = match a.destination {
                    Destination::Memory(m) => Some(self.place(state, &m)),
                    _ => None,
                };
                (a, self.computed(state, &a), place)
            })
            .collect();
        if let Some(out) = out.as_deref_mut() {
            let own = self.own();
            let known = assignments.iter().filter_map(|(a, h, _)| {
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
        }
        if let Some(t) = transfer.as_ref().filter(|t| !t.delayed) {
            self.site(t, state, out);
        }
        self.effects(
            i,
            pc,
            state,
            &assignments,
            transfer.is_some_and(|t| t.is_call),
        );
        transfer
    }

    /// What an instruction leaves in the registers and on the stack.
    fn effects(
        &self,
        i: &I::EncodedInstruction,
        pc: u64,
        state: &mut State,
        assignments: &[Computes<I::Register>],
        is_call: bool,
    ) {
        let (isa, cx, c) = (self.isa, &self.context, self.convention);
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
                // (Under a condition, it may not be moved.)
                let always = m.access.reads() || m.access.writes();
                let by = match m.update {
                    Update::None => None,
                    _ if !always => None,
                    Update::Pre => m.index.is_none().then_some(m.displacement),
                    Update::Post(turbonop_isa::Offset::Immediate(n)) => Some(n),
                    Update::Post(_) => None,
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
                if m.implicit
                    && m.update == Update::None
                    && r.storage() == c.stack.storage()
                    && m.index.is_none()
                {
                    moved = Some(if m.access.writes() {
                        m.displacement
                    } else {
                        i64::from(m.size.unwrap_or(c.width))
                    });
                }
            }
        }
        for (s, held) in (0..).zip(&mut state.registers) {
            if I::Register::from_storage(s).is_some_and(|r| written.contains(r)) {
                *held = None;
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
        for (a, held, place) in assignments {
            match a.destination {
                Destination::Register(r) => self.set(state, r, *held),
                Destination::Memory(m) => {
                    let size = m.size.or(match a.value {
                        Computed::Term(Term::Register(r)) => Some(r.bits().width / 8),
                        _ => None,
                    });
                    if let (Some(Place::Stack(base, at)), Some(held), Some(size)) =
                        (*place, held, size)
                    {
                        state.slots.insert((base, at), (size, *held));
                    }
                }
                Destination::Pc => {}
            }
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

    /// What is known after a call (`t`, if it is one).
    fn called(&self, state: &mut State, t: &Transfer) {
        if !t.is_call {
            return;
        }
        let c = self.convention;
        let (stack, pc, to) = (t.stack, t.at, t.to);
        // (A call of the next instruction, for the return address: how
        // PowerPC's and MIPS's code finds where it is. Nothing is called.)
        if !c.pops && to == Some(Value::Address(t.next)) {
            return;
        }
        // (A call of the next instruction, to pop where it is: 32-bit x86's
        // position-independent code. It only pushes the address.)
        if c.pops
            && to == Some(Value::Address(t.next))
            && let Some(Held {
                value: Value::Stack(base, at),
                certain,
            }) = stack
        {
            let at = at.wrapping_sub(i64::from(c.width));
            let held = |value| Held { value, certain };
            let next = held(Value::Address(t.next));
            state.slots.insert((base, at), (c.width, next));
            self.set(state, c.stack, Some(held(Value::Stack(base, at))));
            return;
        }
        for (s, held) in (0..).zip(&mut state.registers) {
            if I::Register::from_storage(s).is_none_or(|r| (c.clobbered)(r)) {
                *held = None;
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
                value: Value::Address(t.next),
                certain: true,
            };
            state.registers[usize::from(modrm >> 3)] = Some(next);
            return;
        }
        // (One made under a condition, perhaps: what it returns, or what
        // was there.)
        if t.conditional {
            return;
        }
        let result = Held {
            value: Value::Result(pc),
            certain: true,
        };
        self.set(state, c.result, Some(result));
    }
}
