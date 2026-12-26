//! What an instruction's assignments compute, of what the sweep knows.

use turbonop_isa::{
    Assignment, Assignments, Base, BinaryOperator, Destination, FlowKind, Register, RegisterSet,
    Term, Value,
};

use crate::scan::Held;

use super::state::{Building, Kind, Known, Parts, Pending, State, Use, read};
use super::{Reader, Step};

/// What `t` is.
fn term<R: Register>(state: &State, t: Term<R>) -> Option<Known> {
    Some(match t {
        Term::Register(r) => read(state, r)?,
        Term::Constant(c) => Known {
            value: c.cast_unsigned(),
            kind: Kind::Constant,
        },
        Term::Address(a) => Known {
            value: a,
            kind: Kind::Object,
        },
        Term::UpperPart(a) => Known {
            value: a,
            kind: Kind::UpperPart,
        },
    })
}

/// Whether `value` is an ABI's base and what a constant is added to it: how
/// far a place is from it depends on where both are.
fn of_base<R: Register>(state: &State, value: Value<R>) -> bool {
    let registers = match value {
        Value::Binary(_, Term::Register(r), Term::Constant(_))
        | Value::Binary(_, Term::Constant(_), Term::Register(r)) => Some(r),
        Value::AddressOf(m) => match m.base {
            Base::Register(r) => Some(r),
            _ => None,
        },
        _ => None,
    };
    registers
        .and_then(|r| read(state, r))
        .is_some_and(|k| k.kind == Kind::Base)
}

/// `x` and `y`, computed with. (`None`: an operation not followed.)
fn computed(op: BinaryOperator, x: Known, y: Known) -> Option<u64> {
    use BinaryOperator as B;
    #[allow(clippy::cast_possible_truncation)] // (A shift's amount.)
    let shift = y.value as u32;
    Some(match op {
        B::Add => x.value.wrapping_add(y.value),
        B::Subtract => x.value.wrapping_sub(y.value),
        B::And => x.value & y.value,
        B::Or => x.value | y.value,
        B::Xor => x.value ^ y.value,
        B::ShiftLeft => x.value.wrapping_shl(shift),
        B::ShiftRightLogical => x.value.wrapping_shr(shift),
        B::ShiftRightArithmetic => x.value.cast_signed().wrapping_shr(shift).cast_unsigned(),
        B::Multiply => x.value.wrapping_mul(y.value),
        _ => return None,
    })
}

impl<I: Assignments> Reader<'_, I> {
    /// Follows one of the instruction's assignments: what it sets is in
    /// `step`, with what it reads and how.
    #[inline]
    pub(super) fn assign(
        &self,
        state: &mut State,
        step: &mut Step<I>,
        assignment: Assignment<I::Register>,
    ) {
        let Assignment {
            destination,
            value,
            sign_extended_from,
        } = assignment;
        let parts = self.built_of(state, step.pc, value);
        let mut by = Building {
            destination,
            used: I::RegisterSet::default(),
            how: Use::Extends,
            report: None,
            word: None,
        };
        let v = self.value(state, step, &mut by, value);
        let v = v.map(|k| match sign_extended_from {
            Some(bits) if bits < 64 => {
                let shift = 64 - u32::from(bits);
                Known {
                    value: ((k.value << shift).cast_signed() >> shift).cast_unsigned(),
                    ..k
                }
            }
            _ => k,
        });
        // (A word that may be an address: one to report, if so.)
        // (Whose bits say no address, but the number.)
        let parts = Parts {
            relative: parts.relative && by.word.is_none(),
            ..parts
        };
        let address = match (by.word, v) {
            (Some(bias), Some(k)) if k.completes() => {
                by.report = Some(false);
                Some(self.wrap(k.value.wrapping_sub(bias)))
            }
            _ => None,
        };
        // (Building a pinned register, `$gp` from `$t9`, is the ABI's:
        // what it's built from is consumed.)
        let plumbing = matches!(destination, Destination::Register(r)
            if self.options.pinned.iter().any(|&(p, _)| p.storage() == r.storage())
                || self.options.plumbing.iter().any(|p| p.storage() == r.storage()));
        if plumbing {
            by.how = Use::Consumes;
            by.report = None;
        }
        match destination {
            Destination::Register(r) => {
                if let Some(k) = v.filter(|_| by.report.is_some() && self.names(state, value)) {
                    state.held.push(Held {
                        address: address.unwrap_or(self.wrap(k.value)),
                        stored: false,
                    });
                }
                if v.is_some() {
                    match by.how {
                        Use::Extends => step.extended = step.extended.union(&by.used),
                        Use::Consumes => step.consumed = step.consumed.union(&by.used),
                    }
                }
                // (Not the image's address, nor null; nor the address
                // a register it extends holds unreported, the same.)
                let pending = by.report.zip(v).and_then(|(weak, k)| {
                    let to = address.unwrap_or(self.wrap(k.value));
                    let again = by.used.storages().any(|s| {
                        state
                            .pending
                            .get(usize::from(s))
                            .copied()
                            .flatten()
                            .is_some_and(|p| p.to == to && (weak || !p.weak))
                    });
                    (!self.holds_base(Some(k)) && to != 0 && !again).then_some(Pending {
                        from: step.pc,
                        to,
                        parts,
                        weak,
                    })
                });
                if let Some(free) = step.assigned.iter_mut().find(|a| a.is_none()) {
                    *free = Some((r, v, pending, parts));
                }
            }
            Destination::Pc => {
                if let Some(k) = v.filter(|k| k.kind == Kind::Address || k.completes()) {
                    let to = match self.options.words {
                        // (Its low bit says how the code there is read.)
                        Some(bias) if k.kind == Kind::Word => k.value.wrapping_sub(bias) & !1,
                        Some(_) => k.value & !1,
                        None => k.value,
                    };
                    step.found(to, step.via);
                    let to = self.wrap(to);
                    state
                        .found_parts
                        .extend(parts.of(to).filter(|p| p.instruction != step.pc));
                }
                // (A jump through a register: the jump's the
                // reference.)
                step.consumed = step.consumed.union(&by.used);
            }
            // (A store uses what it stores.)
            Destination::Memory(_) => {
                if let Value::Term(t) = value
                    && let Some(k) = term(state, t)
                {
                    let constant =
                        self.options.mask == 0xFFFF_FFFF || self.options.absolute.is_some();
                    let at = match k.kind {
                        Kind::Address | Kind::Object | Kind::Pointer => Some(k.value),
                        Kind::Word | Kind::Constant if constant && k.value >= 0x1000 => {
                            Some(k.value.wrapping_sub(self.options.bias))
                        }
                        _ => None,
                    };
                    state.held.extend(at.map(|at| Held {
                        address: self.wrap(at),
                        stored: true,
                    }));
                }
            }
        }
    }

    /// Whether an instruction that computes `value` names it (or completes
    /// the upper part of it), and doesn't compute it from another address.
    fn names(&self, state: &State, value: Value<I::Register>) -> bool {
        let part = |t: Term<I::Register>| {
            term(state, t).is_some_and(|k| matches!(k.kind, Kind::UpperPart | Kind::Base))
        };
        match value {
            Value::Term(t) => !matches!(t, Term::Register(_)) || part(t),
            Value::Binary(_, a, b) => {
                part(a)
                    || part(b)
                    || matches!((a, b), (Term::Address(_), _) | (_, Term::Address(_)))
            }
            Value::AddressOf(m) => match m.base {
                Base::Register(r) => part(Term::Register(r)),
                _ => true,
            },
            Value::Insert { .. } | Value::Load(_) => true,
        }
    }

    /// The instructions that build `value`, with the one at `pc`, which
    /// computes it.
    fn built_of(&self, state: &State, pc: u64, value: Value<I::Register>) -> Parts {
        // (What it's built from: its first register's or base's parts;
        // a copy keeps them, anything else completes them here.)
        let from_register = |r: I::Register| self.storage(r).map(|s| state.parts[s]);
        let built_from = match value {
            Value::Term(Term::Register(r)) => from_register(r),
            Value::Binary(_, Term::Register(r), _) | Value::Binary(_, _, Term::Register(r)) => {
                from_register(r)
            }
            Value::AddressOf(m) | Value::Load(m) => match (m.base, m.index) {
                (Base::Register(r), _) => from_register(r),
                (Base::Pc, Some(x)) => from_register(x.register),
                _ => None,
            },
            Value::Insert {
                into: Term::Register(r),
                ..
            } => from_register(r),
            _ => None,
        };
        // (From the PC, or a register that is, or an ABI's base:
        // position-relative.)
        let relative = match value {
            Value::Term(Term::Address(_) | Term::UpperPart(_))
            | Value::Binary(_, Term::Address(_), _)
            | Value::Binary(_, _, Term::Address(_)) => true,
            Value::AddressOf(m) | Value::Load(m) if m.base == Base::Pc => true,
            // (MIPS's `_gp_disp`, added to `$t9`.)
            Value::Binary(_, Term::Register(a), Term::Register(b)) => [a, b]
                .into_iter()
                .any(|r| from_register(r).is_some_and(|p| p.relative)),
            _ => built_from.is_some_and(|p| p.relative),
        } || of_base(state, value);
        match (value, built_from) {
            (Value::Term(Term::Register(_)), Some(p)) => p,
            (_, p) => p.unwrap_or_default().and(pc, relative),
        }
    }

    /// What `value` is, if it is known.
    #[inline]
    fn value(
        &self,
        state: &State,
        step: &mut Step<I>,
        by: &mut Building<I>,
        value: Value<I::Register>,
    ) -> Option<Known> {
        match value {
            Value::Term(t) => {
                let k = term(state, t);
                if let (Term::Register(r), Some(_)) = (t, k) {
                    by.used.insert(r);
                }
                match (t, k, self.options.absolute) {
                    // (A constant moved into a register: x86-64's
                    // absolute address, in non-PIE code.)
                    (Term::Constant(_), Some(c), Some(bias)) if c.value >= 0x1_0000 => {
                        by.report = Some(false);
                        Some(Known {
                            value: c.value.wrapping_sub(bias),
                            kind: Kind::Address,
                        })
                    }
                    // (Not a return address: a call's link is no
                    // reference.)
                    (Term::Address(a), _, _) => {
                        let link = step.flow.kind == FlowKind::Call
                            && (a == step.next
                                || matches!(by.destination, Destination::Register(_)));
                        by.report = (!link).then_some(false);
                        k
                    }
                    // (An upper part copied: completed with 0, as
                    // `addi rd, rs, %pcrel_lo(x)` is a page-aligned
                    // `x`'s, `mv`: an address.)
                    (Term::Register(_), Some(u), _) if u.kind == Kind::UpperPart => {
                        by.report = Some(false);
                        Some(Known {
                            kind: Kind::Address,
                            ..u
                        })
                    }
                    _ => k,
                }
            }
            // (32-bit ARM's `add r0, pc, r0`: a distance, loaded, from
            // here to the address.)
            Value::Binary(BinaryOperator::Add, Term::Address(pc), Term::Register(r))
            | Value::Binary(BinaryOperator::Add, Term::Register(r), Term::Address(pc)) => {
                read(state, r).map(|k| {
                    by.used.insert(r);
                    by.how = Use::Consumes;
                    by.report = Some(false);
                    Known {
                        value: pc.wrapping_add(k.value),
                        kind: Kind::Address,
                    }
                })
            }
            Value::Insert {
                into,
                value,
                offset,
                width,
            } => match (term(state, into), term(state, value)) {
                (Some(x), Some(y)) => {
                    if let Term::Register(r) = into {
                        by.used.insert(r);
                    }
                    let bits = !(u64::MAX << width.min(63)) << offset.min(63);
                    let value = x.value & !bits | y.value << offset.min(63) & bits;
                    // (Its halves both: an address, perhaps.)
                    Some(Known {
                        value,
                        kind: match self.options.words {
                            Some(bias) => {
                                by.word = Some(bias);
                                Kind::Word
                            }
                            None => Kind::Constant,
                        },
                    })
                }
                _ => None,
            },
            Value::Binary(op, a, b) => self.binary(state, by, op, [a, b]),
            Value::AddressOf(m) => {
                let to = self
                    .address_of(state, &m)
                    .or_else(|| self.offset_from_base(state, &m));
                if let (Base::Register(r), Some(_)) = (m.base, to) {
                    by.used.insert(r);
                }
                if to.is_some() {
                    by.report = Some(false);
                }
                to.map(|value| Known {
                    value,
                    kind: Kind::Address,
                })
            }
            Value::Load(m) => self.address_of(state, &m).and_then(|at| {
                // (A GOT entry's pointer, weak: what's built on it is
                // the reference; a literal's value.)
                if let Some(value) = (self.options.got)(self.wrap(at)) {
                    step.loaded = None;
                    by.report = Some(true);
                    Some(Known {
                        value,
                        kind: Kind::Pointer,
                    })
                } else {
                    (self.options.literal)(self.wrap(at)).map(|value| match self.options.words {
                        // (Its bytes, as many as are loaded.)
                        Some(bias) => {
                            by.word = (m.size == Some(4)).then_some(bias);
                            let bits = m.size.map_or(64, |s| s.saturating_mul(8));
                            Known {
                                value: value & !u64::MAX.checked_shl(bits).unwrap_or(0),
                                kind: if bits == 32 {
                                    Kind::Word
                                } else {
                                    Kind::Constant
                                },
                            }
                        }
                        None => Known {
                            value,
                            kind: Kind::Constant,
                        },
                    })
                }
            }),
        }
    }

    /// `a` and `b`, computed with.
    fn binary(
        &self,
        state: &State,
        by: &mut Building<I>,
        op: BinaryOperator,
        [a, b]: [Term<I::Register>; 2],
    ) -> Option<Known> {
        let (x, y) = match (term(state, a), term(state, b)) {
            (Some(x), Some(y)) => (x, y),
            // (An upper part, or a GOT's page, and an index: an
            // array's element, whose address a constant completes.
            // What it's built from is used as it was.)
            (Some(k), None) | (None, Some(k))
                if op == BinaryOperator::Add
                    && matches!((a, b), (Term::Register(_), Term::Register(_)))
                    && self.options.words.is_none()
                    && matches!(k.kind, Kind::UpperPart | Kind::Pointer | Kind::Constant)
                    && k.completes() =>
            {
                return Some(k);
            }
            _ => return None,
        };
        let value = computed(op, x, y)?;
        for t in [a, b] {
            if let Term::Register(r) = t {
                by.used.insert(r);
            }
        }
        let kind = self.kind(state, by, op, [(a, x), (b, y)]);
        Some(Known { value, kind })
    }

    /// What kind of value `a` and `b`, computed with, make.
    fn kind(
        &self,
        state: &State,
        by: &mut Building<I>,
        op: BinaryOperator,
        [(a, x), (b, y)]: [(Term<I::Register>, Known); 2],
    ) -> Kind {
        use BinaryOperator as B;
        let additive = matches!(op, B::Add | B::Or | B::Subtract);
        if !additive {
            by.how = Use::Consumes;
        }
        // (Two addresses added: neither's a reference, nor
        // the sum (MIPS's `_gp_disp` and `$t9`: its GOT's
        // pointer); but the image's address plus a table's
        // offset, the table.)
        let image = self.holds_base(Some(x)) || self.holds_base(Some(y));
        let address = |k: Known| k.kind != Kind::Constant && k.completes();
        let both = address(x) && address(y) && !image;
        if additive && both {
            by.how = Use::Consumes;
        }
        // (An address or an upper part, and a constant: an
        // address; but a multiple of 64 KiB, another upper
        // part, as `addis` makes.)
        let completes =
            |k: Known| k.completes() && (self.options.words.is_none() || k.kind != Kind::Constant);
        let of_base_register = [a, b].into_iter().any(|t| {
            matches!(t, Term::Register(r)
                if self.options.bases.iter().any(|b| b.storage() == r.storage()))
        });
        let (part, constant) = match (completes(x), completes(y), op) {
            // (MIPS's upper half of `_gp_disp`, and `$t9`.)
            (true, true, B::Add) if x.kind == Kind::Constant && y.kind != Kind::Constant => {
                (Some(y), x)
            }
            (true, _, _) => (Some(x), y),
            (false, true, B::Add | B::Or) => (Some(y), x),
            _ => (None, y),
        };
        match part {
            // (Two addresses' sum: a base, MIPS's GOT's
            // pointer from `_gp_disp` and `$t9`.)
            Some(_) if additive && both => Kind::Base,
            // (32-bit x86's GOT's address, from the PC;
            // MIPS's, from `$t9`, in whatever register.)
            Some(p) if additive && p.kind == Kind::Base && !of_base_register => Kind::Base,
            // (A word stepped: a word still.)
            Some(p) if additive && p.kind == Kind::Word => {
                let stepped = matches!((by.destination, a),
                    (Destination::Register(d), Term::Register(r))
                        if d.storage() == r.storage());
                if !stepped {
                    by.word = self.options.words;
                }
                Kind::Word
            }
            Some(_) if additive => {
                if constant.kind == Kind::Constant
                    && constant.value != 0
                    && constant.value & 0xFFFF == 0
                {
                    Kind::UpperPart
                } else {
                    // (An address stepped in place, a
                    // pointer moved along its object: no
                    // new reference.)
                    // (Not a GOT entry's pointer, a page
                    // perhaps, completed in place; nor one
                    // nothing used yet: the part of a
                    // larger object that is meant.)
                    let stepped = part
                        .is_some_and(|p| matches!(p.kind, Kind::Address | Kind::Object))
                        && matches!((by.destination, a), (Destination::Register(d), Term::Register(r))
                        if d.storage() == r.storage()
                            && !self.storage(r)
                                .and_then(|s| state.pending[s])
                                .is_some_and(|p| {
                                    p.weak || constant.value < 1 << 31
                                }));
                    if !both && !stepped {
                        by.report = Some(false);
                    }
                    Kind::Address
                }
            }
            _ => Kind::Constant,
        }
    }
}
