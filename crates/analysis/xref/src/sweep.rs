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
    Assignment, Assignments, Base, BinaryOperator, Delay, Destination, FlowKind, MemoryAccess,
    Register, RegisterSet, Term, Value,
};

use crate::scan::{CodeRef, Part, Via};

/// What a register holds, as far as the sweep knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Known {
    value: u64,
    kind: Kind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// A number (an upper part of an absolute address, if it looks like
    /// one).
    Constant,
    /// An upper part (PC-relative, or an address plus a multiple of 4
    /// KiB): no address itself.
    UpperPart,
    /// An object's address, computed (`lea`, `adr`, `adrp` with `add`):
    /// accesses relative to it are the object's, its reference.
    Address,
    /// An object's address one instruction names (`lea`, `adr`, `pcaddi`):
    /// accesses relative to it are the object's (its fields, its slots),
    /// its address's reference the one.
    Object,
    /// A pointer a GOT entry holds (perhaps one of MIPS's pages): what's
    /// accessed relative to it, or built on it, is a reference.
    Pointer,
    /// A number that is an absolute address if it is one of the image's (32-bit
    /// ARM's literals, and its constants made of two halves: see
    /// [`Options::words`]): its value is the number, as the image is
    /// linked. Added to the PC, it was only a distance.
    Word,
    /// An ABI's base (the TOC pointer, the GOT's pointer, a function's own
    /// address at its start): what's accessed relative to it is a
    /// reference; it's none.
    Base,
}

impl Known {
    /// Whether adding a constant to it makes an address.
    fn completes(self) -> bool {
        // (Null is no address; but the first page is a page.)
        self.kind == Kind::UpperPart
            || self.value != 0
                && match self.kind {
                    Kind::Address | Kind::Object | Kind::UpperPart | Kind::Pointer | Kind::Base => {
                        true
                    }
                    Kind::Word => self.value >= 0x1000,
                    // (An absolute upper part: `lui`'s, `lis`'s, `lu12i.w`'s.)
                    Kind::Constant => self.value & 0xFFF == 0 && self.value >= 0x1_0000,
                }
    }
}

/// An address a register holds, from the instruction that computed it,
/// not yet reported.
#[derive(Clone, Copy, Debug)]
struct Pending {
    from: u64,
    to: u64,
    /// The instructions that built it (see [`Parts`]).
    parts: Parts,
    /// Loaded from a GOT entry (perhaps one of MIPS's pages): what's built
    /// on it is the reference, not it.
    weak: bool,
}

/// The instructions that built a value: the first (an upper part's, a
/// PC-relative address's, a GOT entry's load), the second, and the last (the
/// addition that completed it); 0, none; and whether it's from the PC or the
/// function's address (position-relative), or from constants alone. Their
/// bits hold the address's parts: a fingerprint leaves them out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Parts {
    first: u64,
    second: u64,
    last: u64,
    relative: bool,
}

impl Parts {
    /// Those, and the instruction at `pc`, that goes on from them.
    fn and(self, pc: u64, relative: bool) -> Parts {
        match self {
            Parts { first: 0, .. } => Parts {
                first: pc,
                relative,
                ..Parts::default()
            },
            Parts { second: 0, .. } => Parts {
                second: pc,
                relative,
                ..self
            },
            _ => Parts {
                last: pc,
                relative,
                ..self
            },
        }
    }

    /// Its instructions' parts, of a reference to `to`.
    fn of(self, to: u64) -> impl Iterator<Item = Part> {
        [self.first, self.second, self.last]
            .into_iter()
            .filter(|&x| x != 0)
            .map(move |instruction| Part {
                instruction,
                to,
                relative: self.relative,
            })
    }
}

/// How a sweep reads its code: the platform's facts about it.
pub(crate) struct Options<'a, R> {
    /// Addresses' width: 32-bit code's wrap at 32 bits.
    pub mask: u64,
    /// The registers a call may clobber (the ABI's caller-saved ones).
    pub clobbered: &'a dyn Fn(R) -> bool,
    /// What registers hold at the code's start (PowerPC64's r12 and MIPS's
    /// `$t9`, the function's address).
    pub initial: &'a [(R, u64)],
    /// Registers whose value is the same everywhere, however they're set
    /// (MIPS's `$gp`, the image's).
    pub pinned: &'a [(R, u64)],
    /// Registers the ABI keeps (MIPS's `$gp`, its GOT's pointer, computed
    /// from `$t9` whether or not its value is known): what's written to
    /// them is no reference, and what they're computed from is consumed.
    pub plumbing: &'a [R],
    /// Registers that hold a base whatever's computed into them (PowerPC's
    /// r2, the TOC pointer; MIPS's `$gp`): what's accessed relative to them
    /// is a reference (though computing one may be, PowerPC's TOC).
    pub bases: &'a [R],
    /// The image's address (x86-64's `lea r, [__ImageBase]`, as MSVC's
    /// tables are reached: `[r + rcx*4 + table]`): a register holding it
    /// survives calls (the sweep is in address order, not control flow: a
    /// compiler reloads it after a call that changes it), and one that ever
    /// held it is a base for a displacement past the first page (a jump
    /// table's case could reach the access without the `lea`).
    pub image_base: Option<u64>,
    /// x86-64 code that isn't position-independent: absolute addresses (a
    /// memory operand's displacement of at least 64 KiB, whatever its base
    /// and index; a constant moved into a register) are references, less
    /// this.
    pub absolute: Option<u64>,
    /// 32-bit ARM's: a literal code loads, and a constant made of two
    /// halves (`movw` and `movt`), may be an absolute address, less this;
    /// no other constant is part of one.
    pub words: Option<u64>,
    /// Which register a call puts its return address in, if that is all it
    /// does (32-bit x86's position-independent code, which has no other way
    /// to know where it is), and whether it's the next instruction (`call`
    /// of the next, `pop ebx`) that does rather than the function called
    /// (`__x86.get_pc_thunk.bx`); by the call's target, its return address,
    /// and the code there. It, and what a constant is added to it, is a
    /// base.
    pub pc_base: Option<&'a PcBase<'a, R>>,
    /// x86's: the constant an instruction (its bytes) stores, pushes, or
    /// compares with, which no register holds: an absolute address, where
    /// `absolute` says one may be.
    pub immediate: Option<&'a Immediate<'a>>,
    /// A GOT entry's pointer, by its address: what a load of it holds.
    pub got: &'a dyn Fn(u64) -> Option<u64>,
    /// A word of code's sections (a literal), by its address.
    pub literal: &'a dyn Fn(u64) -> Option<u64>,
}

/// See [`Options::immediate`].
pub(crate) type Immediate<'a> = dyn Fn(&[u8]) -> Option<u64> + 'a;

/// See [`Options::pc_base`].
pub(crate) type PcBase<'a, R> = dyn Fn(u64, u64, &[u8]) -> Option<(R, bool)> + 'a;

/// The sweep's state, by storage: its value, the address it holds
/// unreported, and whether it has held the image's address.
struct State {
    known: Vec<Option<Known>>,
    pending: Vec<Option<Pending>>,
    held_base: Vec<bool>,
    parts: Vec<Parts>,
    /// The parts of the references reported.
    found_parts: Vec<Part>,
}

impl State {
    /// Reports the address storage `s` holds unreported.
    fn flush(&mut self, s: usize, out: &mut Vec<CodeRef>) {
        if let Some(p) = self.pending[s].take() {
            out.push(CodeRef {
                from: p.from,
                to: p.to,
                via: Via::AddressOf,
            });
            self.found_parts.extend(p.parts.of(p.to));
        }
    }

    /// Reports the address storage `s` holds unreported, unless it's
    /// weak (dropped).
    fn flush_strong(&mut self, s: usize, out: &mut Vec<CodeRef>) {
        if self.pending[s].is_some_and(|p| p.weak) {
            self.pending[s] = None;
        }
        self.flush(s, out);
    }
}

/// `r`'s value, as its storage holds it (a low part, masked).
fn read<R: Register>(state: &State, r: R) -> Option<Known> {
    let s = usize::from(r.storage()?);
    let k = (*state.known.get(s)?)?;
    let bits = r.bits();
    if bits.offset != 0 {
        return None;
    }
    let value = if bits.width >= 64 {
        k.value
    } else {
        k.value & ((1u64 << bits.width) - 1)
    };
    Some(Known { value, ..k })
}

/// `r`'s storage, if the sweep tracks it.
fn storage<R: Register>(r: R, count: usize) -> Option<usize> {
    r.storage().map(usize::from).filter(|&s| s < count)
}

/// A register an instruction sets: its value, and the address it holds
/// unreported.
type Set<R> = (R, Option<Known>, Option<Pending>, Parts);

/// How an assignment's value uses the registers it reads.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    /// Adds to, ors into, or copies them: an address in one is used.
    Extends,
    /// Shifts, masks, or multiplies them: one in them is consumed.
    Consumes,
}

/// The references of `code`, at `address`, as `isa` decodes it; and how far
/// it was read: to its end, or the first that doesn't decode.
#[allow(clippy::too_many_lines)]
pub(crate) fn sweep<I: Assignments>(
    isa: &I,
    code: &[u8],
    address: u64,
    options: &Options<'_, I::Register>,
    out: &mut Vec<CodeRef>,
    parts_out: Option<&mut Vec<Part>>,
) -> u64 {
    let first = out.len();
    let count = usize::from(I::Register::STORAGE_COUNT);
    let mut state = State {
        known: vec![None; count],
        pending: vec![None; count],
        held_base: vec![false; count],
        parts: vec![Parts::default(); count],
        found_parts: Vec::new(),
    };
    let wrap = |v: u64| v & options.mask;
    let base_value = options.image_base.map(wrap);
    let holds_base = |k: Option<Known>| {
        base_value.is_some()
            && k.is_some_and(|k| {
                matches!(k.kind, Kind::Address | Kind::Object) && Some(k.value) == base_value
            })
    };
    let set = |state: &mut State, r: I::Register, k: Option<Known>| {
        if let Some(s) = storage(r, count) {
            let k = k.map(|k| Known {
                value: wrap(k.value),
                ..k
            });
            state.known[s] = k;
            state.held_base[s] |= holds_base(k);
        }
    };
    for &(r, v) in options.initial.iter().chain(options.pinned) {
        set(
            &mut state,
            r,
            Some(Known {
                value: v,
                kind: Kind::Base,
            }),
        );
    }
    // (The function's address, where it starts: position-relative.)
    for &(r, _) in options.initial {
        if let Some(s) = storage(r, count) {
            state.parts[s].relative = true;
        }
    }
    // (The storages a call clobbers, once.)
    let clobbered: Vec<usize> = (0..count)
        .filter(|&s| {
            u16::try_from(s)
                .ok()
                .and_then(I::Register::from_storage)
                .is_some_and(|r| (options.clobbered)(r))
        })
        .collect();
    let cx = isa.context(code, address);
    // (A call's clobbers, after its delay slot; and what's past an
    // instruction control doesn't fall through, after its.)
    let mut clobber_next = false;
    let mut forget_next = false;
    // (The register the next instruction puts the PC in, and it; and the one
    // that holds the base made of it, to a function's end.)
    let mut popped = None::<(I::Register, u64)>;
    let mut position = None::<(I::Register, Known)>;
    // (Where a call just past itself lands: over a literal.)
    let mut resume = None::<u64>;
    let mut at = 0usize;
    while at < code.len() {
        let pc = address.wrapping_add(at as u64);
        if let Some(end) = isa.data_end(&cx, pc) {
            at = usize::try_from(end.wrapping_sub(address))
                .unwrap_or(usize::MAX)
                .max(at + 1);
            continue;
        }
        let Ok(i) = isa.decode(&cx, &code[at..], pc) else {
            match resume.filter(|&t| t > pc) {
                Some(t) => {
                    at = usize::try_from(t - address).unwrap_or(usize::MAX);
                    resume = None;
                    continue;
                }
                None => break,
            }
        };
        let from = at;
        at += I::len(&i).max(1);
        let next = address.wrapping_add(at as u64);
        let flow = isa.flow(&cx, &i, pc);
        let via_flow = if flow.kind == FlowKind::Call {
            Via::Call
        } else {
            Via::Jump
        };
        // (Its references, at most a few: no allocation per instruction.)
        let mut found = [None::<(u64, Via)>; 8];
        let mut nfound = 0;
        let mut found_push = |to: u64, via: Via| {
            if nfound < found.len() {
                found[nfound] = Some((to, via));
                nfound += 1;
            }
        };
        if let Some(to) = flow.direct_target() {
            found_push(to, via_flow);
        }
        if let (Some(immediate), Some(bias)) = (options.immediate, options.absolute)
            && let Some(value) = code.get(from..at).and_then(immediate)
            && value >= 0x1_0000
        {
            found_push(value.wrapping_sub(bias), Via::AddressOf);
        }

        // Where an access (or a `lea`) is: its base known (an address, or
        // the image's address in its base or index), or the PC's, or
        // absolute.
        let address_of = |state: &State, m: &MemoryAccess<I::Register>| -> Option<u64> {
            let displacement = m.displacement;
            let absolute = || {
                options
                    .absolute
                    .filter(|_| displacement >= 0x1_0000)
                    .map(|bias| displacement.cast_unsigned().wrapping_sub(bias))
            };
            let index_is_base = || {
                m.index
                    .is_some_and(|x| x.shift == 0 && holds_base(read(state, x.register)))
            };
            // (The image's address plus a table's offset: none alone.)
            let from_base =
                |b: u64| (displacement > 0).then(|| b.wrapping_add_signed(displacement));
            // (A register that held the image's address, with an offset
            // past its first page.)
            let held = |r: I::Register| {
                displacement >= 0x1000 && storage(r, count).is_some_and(|s| state.held_base[s])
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
                    let k = read(state, r).map(|k| match options.words {
                        Some(bias) if k.kind == Kind::Word => Known {
                            value: wrap(k.value.wrapping_sub(bias)),
                            ..k
                        },
                        _ => k,
                    });
                    // (Constants are no upper parts of addresses there.)
                    let k = k.filter(|k| options.words.is_none() || k.kind != Kind::Constant);
                    if holds_base(k) || held(r) {
                        from_base(base_value?)
                    } else if let Some(b) = base_value.filter(|_| {
                        index_is_base()
                            || index
                                .is_some_and(|x| m.index.is_some_and(|i| i.shift == 0) && held(x))
                    }) {
                        from_base(b)
                    } else if let Some(k) = k.filter(|k| k.completes()) {
                        // (An array's element, by an index: the array; but
                        // an offset past a page, an image's table's.)
                        match index {
                            Some(_) if options.pc_base.is_some() && k.kind == Kind::Base => {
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
                    match base_value.filter(|_| index_is_base() || some_hold) {
                        Some(b) => from_base(b),
                        None => absolute(),
                    }
                }
                _ => None,
            }
        };
        let (reads, writes) = isa.register_sets(&cx, &i, pc);
        // Its memory: the access is the reference (and its base, a use).
        let mut bases = I::RegisterSet::default();
        // (A GOT entry's pointer it loads, till an assignment has it.)
        let mut loaded = None::<u64>;
        for m in isa.memory_accesses(&cx, &i, pc) {
            // (A segment's, `fs:[rip]`, is a thread's or the system's: no
            // address of the image.)
            if m.access == turbonop_isa::Access::NONE || m.segment.is_some() {
                continue;
            }
            let to = address_of(&state, &m);
            // (`[pc, r0]`: r0 is a distance, no address; but it depends on
            // where the code is.)
            if let (Base::Pc, Some(x)) = (m.base, m.index)
                && let Some(s) = storage(x.register, count)
            {
                state.pending[s] = None;
                if let Some(to) = to {
                    let parts = Parts {
                        relative: true,
                        ..state.parts[s]
                    };
                    state.found_parts.extend(parts.of(wrap(to)));
                }
            }
            let Some(to) = to else {
                continue;
            };
            if let Base::Register(r) = m.base {
                bases.insert(r);
                // (Loaded through a GOT entry: below.)
                let got = m.access.reads() && (options.got)(wrap(to)).is_some();
                // (The address its base holds unreported, itself (a jump
                // table's entries, by an index): that address's
                // reference is the one; and an object's one instruction
                // named, its fields and slots: the object's.)
                let same = storage(r, count)
                    .and_then(|s| state.pending[s])
                    .is_some_and(|p| !p.weak && p.to == wrap(to));
                let image_relative = base_value.is_some()
                    && ((m.displacement >= 0x1000
                        && storage(r, count).is_some_and(|s| state.held_base[s]))
                        || m.index
                            .is_some_and(|x| holds_base(read(&state, x.register))));
                let object = !image_relative
                    && read(&state, r)
                        .is_some_and(|k| k.kind == Kind::Object && !holds_base(Some(k)));
                if !got && (same || object) {
                    continue;
                }
            }
            // (A GOT entry's load isn't of the entry: the pointer it loads
            // is followed, and refers where it's used.)
            if m.access.reads()
                && let Some(pointer) = (options.got)(wrap(to))
            {
                loaded = Some(pointer);
                // (Nor is the entry's address, computed to load it, one:
                // the instructions that did hold it, though.)
                if let Base::Register(r) = m.base
                    && let Some(s) = storage(r, count)
                {
                    let p = state.pending[s].filter(|p| !p.weak && p.to == wrap(to));
                    if let Some(p) = p {
                        state.pending[s] = None;
                        state.found_parts.extend(p.parts.of(p.to));
                    } else if state.known[s].is_some_and(|k| k.kind == Kind::Base) {
                        state.found_parts.extend(state.parts[s].of(wrap(to)));
                    }
                }
            } else {
                found_push(to, Via::Address);
                if let Base::Register(r) = m.base
                    && let Some(s) = storage(r, count)
                {
                    let p = state.parts[s];
                    state.found_parts.extend(p.of(wrap(to)));
                }
            }
        }

        // What it computes.
        let term = |state: &State, t: Term<I::Register>| -> Option<Known> {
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
        };
        // (The registers its assignments read, and how; what they set.)
        let mut extended = I::RegisterSet::default();
        let mut consumed = I::RegisterSet::default();
        let mut assigned: [Option<Set<I::Register>>; 4] = [None; 4];
        let mut n = 0;
        for Assignment {
            destination,
            value,
            sign_extended_from,
        } in isa.possible_assignments(&cx, &i, pc)
        {
            let mut used = I::RegisterSet::default();
            let mut how = Use::Extends;
            // (What it's built from: its first register's or base's parts;
            // a copy keeps them, anything else completes them here.)
            let from_register = |r: I::Register| storage(r, count).map(|s| state.parts[s]);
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
            // (From the PC, or a register that is: position-relative.)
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
            };
            let parts = match (value, built_from) {
                (Value::Term(Term::Register(_)), Some(p)) => p,
                (_, p) => p.unwrap_or_default().and(pc, relative),
            };
            // (Its value, and whether it's an address to report, weak if
            // a GOT entry's.)
            let mut report = None::<bool>;
            // (What a word it may be the address of is less, if it is one.)
            let mut word = None::<u64>;
            let v = match value {
                Value::Term(t) => {
                    let k = term(&state, t);
                    if let (Term::Register(r), Some(_)) = (t, k) {
                        used.insert(r);
                    }
                    match (t, k, options.absolute) {
                        // (A constant moved into a register: x86-64's
                        // absolute address, in non-PIE code.)
                        (Term::Constant(_), Some(c), Some(bias)) if c.value >= 0x1_0000 => {
                            report = Some(false);
                            Some(Known {
                                value: c.value.wrapping_sub(bias),
                                kind: Kind::Address,
                            })
                        }
                        // (Not a return address: a call's link is no
                        // reference.)
                        (Term::Address(a), _, _) => {
                            let link = flow.kind == FlowKind::Call
                                && (a == next || matches!(destination, Destination::Register(_)));
                            report = (!link).then_some(false);
                            k
                        }
                        // (An upper part copied: completed with 0, as
                        // `addi rd, rs, %pcrel_lo(x)` is a page-aligned
                        // `x`'s, `mv`: an address.)
                        (Term::Register(_), Some(u), _) if u.kind == Kind::UpperPart => {
                            report = Some(false);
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
                    read(&state, r).map(|k| {
                        used.insert(r);
                        how = Use::Consumes;
                        report = Some(false);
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
                } => match (term(&state, into), term(&state, value)) {
                    (Some(x), Some(y)) => {
                        if let Term::Register(r) = into {
                            used.insert(r);
                        }
                        let bits = !(u64::MAX << width.min(63)) << offset.min(63);
                        let value = x.value & !bits | y.value << offset.min(63) & bits;
                        // (Its halves both: an address, perhaps.)
                        Some(Known {
                            value,
                            kind: match options.words {
                                Some(bias) => {
                                    word = Some(bias);
                                    Kind::Word
                                }
                                None => Kind::Constant,
                            },
                        })
                    }
                    _ => None,
                },
                Value::Binary(op, a, b) => match (term(&state, a), term(&state, b)) {
                    (Some(x), Some(y)) => {
                        for t in [a, b] {
                            if let Term::Register(r) = t {
                                used.insert(r);
                            }
                        }
                        use BinaryOperator as B;
                        #[allow(clippy::cast_possible_truncation)] // (A shift's amount.)
                        let shift = y.value as u32;
                        let value = match op {
                            B::Add => x.value.wrapping_add(y.value),
                            B::Subtract => x.value.wrapping_sub(y.value),
                            B::And => x.value & y.value,
                            B::Or => x.value | y.value,
                            B::Xor => x.value ^ y.value,
                            B::ShiftLeft => x.value.wrapping_shl(shift),
                            B::ShiftRightLogical => x.value.wrapping_shr(shift),
                            B::ShiftRightArithmetic => {
                                x.value.cast_signed().wrapping_shr(shift).cast_unsigned()
                            }
                            B::Multiply => x.value.wrapping_mul(y.value),
                            _ => continue,
                        };
                        let additive = matches!(op, B::Add | B::Or | B::Subtract);
                        if !additive {
                            how = Use::Consumes;
                        }
                        // (Two addresses added: neither's a reference, nor
                        // the sum (MIPS's `_gp_disp` and `$t9`: its GOT's
                        // pointer); but the image's address plus a table's
                        // offset, the table.)
                        let image = holds_base(Some(x)) || holds_base(Some(y));
                        let address = |k: Known| k.kind != Kind::Constant && k.completes();
                        let both = address(x) && address(y) && !image;
                        if additive && both {
                            how = Use::Consumes;
                        }
                        // (An address or an upper part, and a constant: an
                        // address; but a multiple of 64 KiB, another upper
                        // part, as `addis` makes.)
                        let completes = |k: Known| {
                            k.completes() && (options.words.is_none() || k.kind != Kind::Constant)
                        };
                        let of_base_register = [a, b].into_iter().any(|t| {
                            matches!(t, Term::Register(r)
                                if options.bases.iter().any(|b| b.storage() == r.storage()))
                        });
                        let (part, constant) = match (completes(x), completes(y), op) {
                            // (MIPS's upper half of `_gp_disp`, and `$t9`.)
                            (true, true, B::Add)
                                if x.kind == Kind::Constant && y.kind != Kind::Constant =>
                            {
                                (Some(y), x)
                            }
                            (true, _, _) => (Some(x), y),
                            (false, true, B::Add | B::Or) => (Some(y), x),
                            _ => (None, y),
                        };
                        let kind = match part {
                            // (Two addresses' sum: a base, MIPS's GOT's
                            // pointer from `_gp_disp` and `$t9`.)
                            Some(_) if additive && both => Kind::Base,
                            // (32-bit x86's GOT's address, from the PC;
                            // MIPS's, from `$t9`, in whatever register.)
                            Some(p) if additive && p.kind == Kind::Base && !of_base_register => {
                                Kind::Base
                            }
                            // (A word stepped: a word still.)
                            Some(p) if additive && p.kind == Kind::Word => {
                                let stepped = matches!((destination, a),
                                    (Destination::Register(d), Term::Register(r))
                                        if d.storage() == r.storage());
                                if !stepped {
                                    word = options.words;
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
                                    // perhaps, completed in place.)
                                    let stepped = part.is_some_and(|p| {
                                        matches!(p.kind, Kind::Address | Kind::Object)
                                    }) && matches!((destination, a), (Destination::Register(d), Term::Register(r))
                                            if d.storage() == r.storage()
                                                && !storage(r, count)
                                                    .and_then(|s| state.pending[s])
                                                    .is_some_and(|p| p.weak));
                                    if !both && !stepped {
                                        report = Some(false);
                                    }
                                    Kind::Address
                                }
                            }
                            _ => Kind::Constant,
                        };
                        Some(Known { value, kind })
                    }
                    _ => None,
                },
                Value::AddressOf(m) => {
                    let to = address_of(&state, &m);
                    if let (Base::Register(r), Some(_)) = (m.base, to) {
                        used.insert(r);
                    }
                    if to.is_some() {
                        report = Some(false);
                    }
                    to.map(|value| Known {
                        value,
                        kind: Kind::Address,
                    })
                }
                Value::Load(m) => address_of(&state, &m).and_then(|at| {
                    // (A GOT entry's pointer, weak: what's built on it is
                    // the reference; a literal's value.)
                    if let Some(value) = (options.got)(wrap(at)) {
                        loaded = None;
                        report = Some(true);
                        Some(Known {
                            value,
                            kind: Kind::Pointer,
                        })
                    } else {
                        (options.literal)(wrap(at)).map(|value| match options.words {
                            // (Its bytes, as many as are loaded.)
                            Some(bias) => {
                                word = (m.size == Some(4)).then_some(bias);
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
            };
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
                relative: parts.relative && word.is_none(),
                ..parts
            };
            let address = match (word, v) {
                (Some(bias), Some(k)) if k.completes() => {
                    report = Some(false);
                    Some(wrap(k.value.wrapping_sub(bias)))
                }
                _ => None,
            };
            // (Building a pinned register, `$gp` from `$t9`, is the ABI's:
            // what it's built from is consumed.)
            let plumbing = matches!(destination, Destination::Register(r)
                if options.pinned.iter().any(|&(p, _)| p.storage() == r.storage())
                    || options.plumbing.iter().any(|p| p.storage() == r.storage()));
            if plumbing {
                how = Use::Consumes;
                report = None;
            }
            match destination {
                Destination::Register(r) => {
                    if v.is_some() {
                        match how {
                            Use::Extends => extended = extended.union(&used),
                            Use::Consumes => consumed = consumed.union(&used),
                        }
                    }
                    // (Not the image's address, nor null; nor the address
                    // a register it extends holds unreported, the same.)
                    let pending = report.zip(v).and_then(|(weak, k)| {
                        let to = address.unwrap_or(wrap(k.value));
                        let again = used.storages().any(|s| {
                            state
                                .pending
                                .get(usize::from(s))
                                .copied()
                                .flatten()
                                .is_some_and(|p| p.to == to && (weak || !p.weak))
                        });
                        (!holds_base(Some(k)) && to != 0 && !again).then_some(Pending {
                            from: pc,
                            to,
                            parts,
                            weak,
                        })
                    });
                    if n < assigned.len() {
                        assigned[n] = Some((r, v, pending, parts));
                        n += 1;
                    }
                }
                Destination::Pc => {
                    if let Some(k) = v.filter(|k| k.kind == Kind::Address || k.completes()) {
                        let to = match options.words {
                            // (Its low bit says how the code there is read.)
                            Some(bias) if k.kind == Kind::Word => k.value.wrapping_sub(bias) & !1,
                            Some(_) => k.value & !1,
                            None => k.value,
                        };
                        found_push(to, via_flow);
                        let to = wrap(to);
                        state
                            .found_parts
                            .extend(parts.of(to).filter(|p| p.instruction != pc));
                    }
                    // (A jump through a register: the jump's the
                    // reference.)
                    consumed = consumed.union(&used);
                }
                // (A store uses what it stores.)
                Destination::Memory(_) => {}
            }
        }
        // (One used as it's loaded, as x86's `add rax, [rip + entry]` does.)
        if let Some(to) = loaded.filter(|&to| wrap(to) != 0) {
            out.push(CodeRef {
                from: pc,
                to: wrap(to),
                via: Via::AddressOf,
            });
        }
        for (to, via) in found.into_iter().flatten() {
            out.push(CodeRef {
                from: pc,
                to: wrap(to),
                via,
            });
        }
        // What its assignments read: extended (an address used: reported,
        // but a GOT entry's), or consumed (dropped); its bases, used (but
        // a GOT entry's pointer); anything else it reads, used.
        let used = extended.union(&bases).difference(&consumed);
        for s in reads.intersection(&consumed).storages() {
            if let Some(p) = state.pending.get_mut(usize::from(s)) {
                *p = None;
            }
        }
        for s in reads.intersection(&used).storages() {
            if usize::from(s) < count {
                state.flush_strong(usize::from(s), out);
            }
        }
        for s in reads.difference(&used).difference(&consumed).storages() {
            if usize::from(s) < count {
                state.flush(usize::from(s), out);
            }
        }
        // What it writes no longer holds what it did (but what it set).
        for s in writes.storages() {
            let k = usize::from(s);
            if k < count {
                state.flush(k, out);
                state.known[k] = None;
            }
        }
        for (r, v, pending, parts) in assigned.into_iter().flatten() {
            let base = options.bases.iter().any(|b| b.storage() == r.storage());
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
            set(&mut state, r, v);
            if let Some(s) = storage(r, count) {
                state.pending[s] = pending;
                state.parts[s] = parts;
            }
            let from_position = options.pc_base.is_some();
            if let Some(k) = v.filter(|k| base || from_position && k.kind == Kind::Base) {
                // (Computing it is no reference, but what it's made of
                // depends on where the code is.)
                let own = parts.and(pc, true);
                state.found_parts.extend(own.of(wrap(k.value)));
                if from_position {
                    position = Some((r, k));
                }
            }
        }
        if let Some((r, at)) = popped.take() {
            let k = Known {
                value: at,
                kind: Kind::Base,
            };
            set(&mut state, r, Some(k));
            position = Some((r, k));
        }
        // (Pinned registers are what they are, whatever set them.)
        for &(r, v) in options.pinned {
            set(
                &mut state,
                r,
                Some(Known {
                    value: v,
                    kind: Kind::Base,
                }),
            );
            if let Some(s) = storage(r, count) {
                state.pending[s] = None;
            }
        }
        // (A call clobbers the caller-saved registers, once its delay slot
        // has run; but one holding the image's address.)
        let forget = |state: &mut State, out: &mut Vec<CodeRef>| {
            for &s in &clobbered {
                if !holds_base(state.known[s]) {
                    state.flush(s, out);
                    state.known[s] = None;
                }
            }
        };
        if clobber_next {
            forget(&mut state, out);
            clobber_next = false;
        }
        // (Past a return or a trap, code is reached from elsewhere (a cold
        // block's branch, a funclet): what registers held is unknown but the
        // ABI's.)
        let forget_all = |state: &mut State, out: &mut Vec<CodeRef>| {
            for s in 0..count {
                state.flush(s, out);
                state.known[s] = None;
            }
            // (The GOT's address, in a register calls keep, is the
            // function's.)
            if let Some((r, k)) = position.filter(|p| !(options.clobbered)(p.0)) {
                set(state, r, Some(k));
            }
            for &(r, v) in options.initial.iter().chain(options.pinned) {
                if options
                    .pinned
                    .iter()
                    .any(|&(p, _)| p.storage() == r.storage())
                    || options.bases.iter().any(|b| b.storage() == r.storage())
                {
                    set(
                        state,
                        r,
                        Some(Known {
                            value: v,
                            kind: Kind::Base,
                        }),
                    );
                }
            }
        };
        if forget_next {
            forget_all(&mut state, out);
            forget_next = false;
        }
        // (Not past a jump: compilers hoist what the code it jumps to
        // uses.)
        if !flow.falls_through() && matches!(flow.kind, FlowKind::Return | FlowKind::Trap) {
            if flow.delay == Delay::None {
                forget_all(&mut state, out);
            } else {
                forget_next = true;
            }
        }
        // (A call of the next instruction, `bcl 20, 31, .+4`, reads the PC:
        // nothing's called.)
        if flow.kind == FlowKind::Call && flow.direct_target() != Some(next) {
            if flow.delay == Delay::None {
                forget(&mut state, out);
            } else {
                clobber_next = true;
            }
            // (A call just past itself, over a literal: on, after it.)
            resume = flow.direct_target().filter(|&t| t > pc && t - pc <= 16);
        }
        if flow.kind == FlowKind::Call
            && let (Some(base), Some(target)) = (options.pc_base, flow.direct_target())
            && let Some((r, pop)) = base(target, next, code.get(at..).unwrap_or_default())
        {
            if pop {
                popped = Some((r, next));
            } else {
                let k = Known {
                    value: next,
                    kind: Kind::Base,
                };
                set(&mut state, r, Some(k));
                position = Some((r, k));
            }
        }
    }
    for s in 0..count {
        state.flush(s, out);
    }
    // (Data among its own code isn't another's: a table's start, a
    // literal.)
    let mut k = first;
    while let Some(r) = out.get(k) {
        if isa.data_end(&cx, r.to).is_some() {
            out.swap_remove(k);
        } else {
            k += 1;
        }
    }
    // (In address order, as each was made: an address reported when it's
    // used is its computing instruction's.)
    out[first..].sort_by_key(|r| r.from);
    if let Some(parts) = parts_out {
        parts.append(&mut state.found_parts);
        parts.sort_unstable_by_key(|p| (p.instruction, p.to, p.relative));
        parts.dedup();
    }
    address.wrapping_add(at.min(code.len()) as u64)
}
