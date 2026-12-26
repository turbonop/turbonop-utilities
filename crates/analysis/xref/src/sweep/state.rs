//! What the sweep knows as it goes: what registers hold, and what of it
//! isn't reported yet; and how it is told to read an instruction set.

use turbonop_isa::{Assignments, Destination, Register};

use crate::scan::{CodeRef, Part, Via};

/// What a register holds, as far as the sweep knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Known {
    pub(super) value: u64,
    pub(super) kind: Kind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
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
    /// An ABI's base.
    pub(super) fn base(value: u64) -> Self {
        Known {
            value,
            kind: Kind::Base,
        }
    }

    /// Whether adding a constant to it makes an address.
    pub(super) fn completes(self) -> bool {
        // (Null is no address; but the first page is a page, and a GOT's
        // entry has one.)
        matches!(self.kind, Kind::UpperPart | Kind::Pointer)
            || self.value != 0
                && match self.kind {
                    Kind::Address | Kind::Object | Kind::Base => true,
                    Kind::UpperPart | Kind::Pointer => true,
                    Kind::Word => self.value >= 0x1000,
                    // (An absolute upper part: `lui`'s, `lis`'s, `lu12i.w`'s.)
                    Kind::Constant => self.value & 0xFFF == 0 && self.value >= 0x1_0000,
                }
    }
}

/// An address a register holds, from the instruction that computed it,
/// not yet reported.
#[derive(Clone, Copy, Debug)]
pub(super) struct Pending {
    pub(super) from: u64,
    pub(super) to: u64,
    /// The instructions that built it (see [`Parts`]).
    pub(super) parts: Parts,
    /// Loaded from a GOT entry (perhaps one of MIPS's pages): what's built
    /// on it is the reference, not it.
    pub(super) weak: bool,
}

/// The instructions that built a value: the first (an upper part's, a
/// PC-relative address's, a GOT entry's load), the second, and the last (the
/// addition that completed it); 0, none; and whether it's from the PC or the
/// function's address (position-relative), or from constants alone. Their
/// bits hold the address's parts: a fingerprint leaves them out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Parts {
    pub(super) first: u64,
    pub(super) second: u64,
    pub(super) last: u64,
    pub(super) relative: bool,
}

impl Parts {
    /// Those, and the instruction at `pc`, that goes on from them.
    pub(super) fn and(self, pc: u64, relative: bool) -> Parts {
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
    pub(super) fn of(self, to: u64) -> impl Iterator<Item = Part> {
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
    /// What an absolute address is less, to be one of the code's.
    pub bias: u64,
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
    /// 32-bit PowerPC's: an address computed from where the code is (`bcl`
    /// of the next instruction, `mflr`) into a register calls keep is the
    /// function's base (its `.got2`'s), no reference.
    pub base_of_link: bool,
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
pub(super) struct State {
    pub(super) known: Vec<Option<Known>>,
    pub(super) pending: Vec<Option<Pending>>,
    pub(super) held_base: Vec<bool>,
    pub(super) parts: Vec<Parts>,
    /// The parts of the references reported.
    pub(super) found_parts: Vec<Part>,
    /// The addresses stored in memory (see [`crate::scan_stores`]).
    pub(super) stored: Vec<u64>,
}

impl State {
    /// Reports the address storage `s` holds unreported.
    pub(super) fn flush(&mut self, s: usize, out: &mut Vec<CodeRef>) {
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
    pub(super) fn flush_strong(&mut self, s: usize, out: &mut Vec<CodeRef>) {
        if self.pending[s].is_some_and(|p| p.weak) {
            self.pending[s] = None;
        }
        self.flush(s, out);
    }
}

/// A function's base (its GOT's pointer), in a register calls keep: there
/// until something else is written to it. In address order, the code past a
/// return finds it again, if what was written last before the return was the
/// caller's value restored: with no other control flow between.
#[derive(Clone, Copy, Debug)]
pub(super) struct Kept {
    pub(super) storage: usize,
    known: Known,
    parts: Parts,
    /// Whether something was written to it since the last branch or call.
    written: bool,
}

/// Those a function keeps (a few at most).
#[derive(Default)]
pub(super) struct Keeps {
    kept: Vec<Kept>,
    /// The storages written so far: only the first value one holds is kept
    /// (a register used for others is as another branch left it).
    written: Vec<usize>,
}

impl Keeps {
    /// An instruction writes storage `s`; if it's a register calls keep,
    /// and the `value` it writes the function's base, that is kept.
    pub(super) fn write(&mut self, s: usize, value: Option<Known>, parts: Parts) {
        let base = value.filter(|k| k.kind == Kind::Base);
        if let Some(k) = self.kept.iter_mut().find(|k| k.storage == s) {
            // (Built in steps, each a base: the last.)
            k.written = base.is_none();
            if let Some(known) = base {
                k.known = known;
                k.parts = parts;
            }
        } else if !self.written.contains(&s) {
            // (Built in steps, it's what the last makes.)
            let steps = value.is_some() && parts.relative;
            match base {
                Some(known) => self.kept.push(Kept {
                    storage: s,
                    known,
                    parts,
                    written: false,
                }),
                None if !steps => self.written.push(s),
                None => {}
            }
        }
    }

    /// A branch or a call: what was written since the last is no restoring.
    pub(super) fn branch(&mut self) {
        let written = &mut self.written;
        self.kept.retain(|k| {
            if k.written {
                written.push(k.storage);
            }
            !k.written
        });
    }

    /// The function's code left (a return, a jump out of it): what's past
    /// that finds them again.
    pub(super) fn restore(&mut self, state: &mut State) {
        for k in &mut self.kept {
            k.written = false;
            state.known[k.storage] = Some(k.known);
            state.parts[k.storage] = k.parts;
        }
    }
}

/// `r`'s value, as its storage holds it (a low part, masked).
pub(super) fn read<R: Register>(state: &State, r: R) -> Option<Known> {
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
pub(super) fn storage<R: Register>(r: R, count: usize) -> Option<usize> {
    r.storage().map(usize::from).filter(|&s| s < count)
}

/// A register an instruction sets: its value, and the address it holds
/// unreported.
pub(super) type Set<R> = (R, Option<Known>, Option<Pending>, Parts);

/// An assignment being followed: the registers its value is made of, and
/// how it uses them.
pub(super) struct Building<I: Assignments> {
    pub(super) destination: Destination<I::Register>,
    pub(super) used: I::RegisterSet,
    pub(super) how: Use,
    /// Whether it's an address to report, weak if a GOT entry's.
    pub(super) report: Option<bool>,
    /// What a word it may be the address of is less, if it is one.
    pub(super) word: Option<u64>,
}

/// What of the control flow matters past an instruction.
pub(super) struct Control<R> {
    /// A call's clobbers, after its delay slot; and what's past an
    /// instruction control doesn't fall through, after its.
    pub(super) clobber_next: bool,
    pub(super) forget_next: bool,
    pub(super) restore_next: bool,
    /// The register the next instruction puts the PC in, and it; and the one
    /// that holds the base made of it, to a function's end.
    pub(super) popped: Option<(R, u64)>,
    pub(super) position: Option<(R, Known)>,
    /// Where a call just past itself lands: over a literal.
    pub(super) resume: Option<u64>,
    pub(super) keeps: Keeps,
}

impl<R> Default for Control<R> {
    fn default() -> Self {
        Control {
            clobber_next: false,
            forget_next: false,
            restore_next: false,
            popped: None,
            position: None,
            resume: None,
            keeps: Keeps::default(),
        }
    }
}

/// How an assignment's value uses the registers it reads.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Use {
    /// Adds to, ors into, or copies them: an address in one is used.
    Extends,
    /// Shifts, masks, or multiplies them: one in them is consumed.
    Consumes,
}
