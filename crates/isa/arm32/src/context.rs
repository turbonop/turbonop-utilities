//! What a function's code says of its instructions as a whole
//! ([`Context`]): which ones IT blocks make conditional, and which bytes
//! among them are data.

use alloc::vec::Vec;

use turbonop_isa::Target;

use crate::effects::Form;
use crate::operand::{Kind, Layout, bits};
use crate::{Condition, EncodedInstruction, InstructionSet, effects_of, opcode_of, opcodes, specs};

/// Code's context: the instructions IT blocks make conditional (T32's, by
/// address), and their conditions; and the data among the code.
///
/// [`Isa::context`](turbonop_isa::Isa::context) finds them by reading the
/// code from its start; a hand-assembled function's conditions are given
/// with [`insert`](Context::insert). Keyed by address: code moved
/// elsewhere needs a context for its new place.
///
/// The data are the literal pools' words that instructions before them
/// load, and the jump tables after TBB and TBH, and those of A32's code
/// that jumps by a table's word (`adr r2, table; ldr r0, [r2, r0, lsl #2];
/// add pc, r2, r0`), as far as they are told by their targets: a table
/// ends where the first of the code it leads to begins. (Tables' numbers are
/// in the data's byte order, which the code's doesn't say (BE8): the one in
/// which the first leads into the code.)
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Context {
    /// Sorted by address.
    conditions: Vec<(u64, Condition)>,
    /// The data's starts and ends, sorted, apart from one another.
    data: Vec<(u64, u64)>,
    /// Each jump by a table (its address), and a target of it, in order.
    targets: Vec<(u64, u64)>,
}

/// The most bytes from the code's start this reads tables in: a table is
/// bounded by its targets, which are in the code.
const MOST_ENTRIES: usize = 1 << 16;

impl Context {
    /// No IT blocks, and no data.
    pub const fn new() -> Context {
        Context {
            conditions: Vec::new(),
            data: Vec::new(),
            targets: Vec::new(),
        }
    }

    /// The condition an IT block gives the instruction at `address`, if
    /// one does.
    #[inline]
    pub fn it_condition(&self, address: u64) -> Option<Condition> {
        if self.conditions.is_empty() {
            return None;
        }
        let address = address & !1;
        self.conditions
            .binary_search_by_key(&address, |&(a, _)| a)
            .ok()
            .and_then(|k| self.conditions.get(k))
            .map(|&(_, c)| c)
    }

    /// Whether the instruction at `address` is in an IT block.
    #[inline]
    pub fn in_it_block(&self, address: u64) -> bool {
        self.it_condition(address).is_some()
    }

    /// Puts the instruction at `address` in an IT block, with condition
    /// `condition`.
    pub fn insert(&mut self, address: u64, condition: Condition) {
        let address = address & !1;
        match self.conditions.binary_search_by_key(&address, |&(a, _)| a) {
            Ok(k) => {
                if let Some(e) = self.conditions.get_mut(k) {
                    e.1 = condition;
                }
            }
            Err(k) => self.conditions.insert(k, (address, condition)),
        }
    }

    /// The instructions in IT blocks, and their conditions, by address.
    pub fn conditions(&self) -> &[(u64, Condition)] {
        &self.conditions
    }

    /// The data among the code: each run's start and end, in order.
    pub fn data(&self) -> &[(u64, u64)] {
        &self.data
    }

    /// Where the data `address` is in ends, if it's in any.
    #[inline]
    pub(crate) fn data_end(&self, address: u64) -> Option<u64> {
        if self.data.is_empty() {
            return None;
        }
        let k = self.data.partition_point(|&(start, _)| start <= address);
        let &(_, end) = self.data.get(k.checked_sub(1)?)?;
        (address < end).then_some(end)
    }

    /// The targets of the jump by a table at `address`.
    pub(crate) fn table_targets(&self, address: u64, f: &mut dyn FnMut(u64)) {
        let address = address & !1;
        let first = self.targets.partition_point(|&(a, _)| a < address);
        for &(a, to) in self.targets.iter().skip(first) {
            if a != address {
                break;
            }
            f(to);
        }
    }

    /// `code`'s, at `address`, read from its start as `set`.
    pub(crate) fn of(set: InstructionSet, code: &[u8], address: u64) -> Context {
        let address = address & !1;
        let mut reader = Reader {
            code,
            address,
            cx: Context::new(),
            literals: Vec::new(),
        };
        reader.read(set);
        let mut cx = reader.cx;
        // (Sorted, unless the addresses wrapped.)
        cx.conditions.sort_unstable_by_key(|&(a, _)| a);
        cx.targets.sort_unstable();
        cx.targets.dedup();
        cx
    }
}

/// The conditions of an IT block's instructions (`firstcond` and `mask`
/// are the IT instruction's), in order: as many as it has.
fn it_conditions(firstcond: u32, mask: u32) -> impl Iterator<Item = Condition> {
    let mask = mask & 15;
    let n = if mask == 0 {
        0
    } else {
        4 - mask.trailing_zeros()
    };
    let state = (firstcond & 15) << 4 | mask;
    (0..n).map(move |k| Condition::from_bits(firstcond & 0xE | (state >> (4 - k)) & 1))
}

/// Whether `h` is an IT instruction (a nonzero mask: else a hint).
#[inline]
fn is_it(h: u16) -> bool {
    h & 0xFF00 == 0xBF00 && h & 0xF != 0
}

/// Reads a function's code from its start, over the data in it.
struct Reader<'a> {
    code: &'a [u8],
    address: u64,
    cx: Context,
    /// The literals loaded so far that are still ahead: offsets, start
    /// and end, sorted.
    literals: Vec<(usize, usize)>,
}

impl Reader<'_> {
    fn halfword(&self, at: usize) -> Option<u16> {
        let b = self.code.get(at..)?.first_chunk::<2>()?;
        Some(u16::from_le_bytes(*b))
    }

    fn word(&self, at: usize) -> Option<u32> {
        let b = self.code.get(at..)?.first_chunk::<4>()?;
        Some(u32::from_le_bytes(*b))
    }

    /// [`halfword`](Self::halfword), of data, big-endian if `big`.
    fn data_halfword(&self, at: usize, big: bool) -> Option<u16> {
        self.halfword(at)
            .map(|h| if big { h.swap_bytes() } else { h })
    }

    /// [`word`](Self::word), of data, big-endian if `big`.
    fn data_word(&self, at: usize, big: bool) -> Option<u32> {
        self.word(at).map(|w| if big { w.swap_bytes() } else { w })
    }

    /// The instruction at `at`, and its length, whether or not it decodes.
    fn instruction(
        &self,
        set: InstructionSet,
        at: usize,
    ) -> Option<(Option<EncodedInstruction>, usize)> {
        if set == InstructionSet::A32 {
            let w = self.word(at)?;
            let i = opcode_of(set, w).map(|o| EncodedInstruction::of(o, w));
            return Some((i, 4));
        }
        let first = self.halfword(at)?;
        let (w, len) = if crate::is_t32_wide(first) {
            let second = self.halfword(at + 2)?;
            (u32::from(first) << 16 | u32::from(second), 4)
        } else {
            (u32::from(first), 2)
        };
        Some((opcode_of(set, w).map(|o| EncodedInstruction::of(o, w)), len))
    }

    /// Notes data from offset `start` to `end`, past all noted before.
    fn data(&mut self, start: usize, end: usize) {
        let start = self.address.wrapping_add(start as u64);
        let end = self.address.wrapping_add(end as u64);
        match self.cx.data.last_mut() {
            Some(last) if last.1 >= start => last.1 = last.1.max(end),
            _ => self.cx.data.push((start, end)),
        }
    }

    fn read(&mut self, set: InstructionSet) {
        let mut at = 0usize;
        // The conditions an IT block has left to give.
        let mut it: [Option<Condition>; 4] = [None; 4];
        // The last address an ADR made in this code (a table's, perhaps).
        let mut table = None::<usize>;
        while let Some((i, len)) = self.instruction(set, at) {
            // (A literal: over it.)
            if let Some(&(start, end)) = self.literals.first()
                && start <= at
            {
                self.literals.remove(0);
                if end > at {
                    self.data(at, end);
                    at = end;
                }
                continue;
            }
            let pc = self.address.wrapping_add(at as u64);
            if let Some(c) = it[0] {
                self.cx.conditions.push((pc, c));
                it.rotate_left(1);
                it[3] = None;
            }
            if set == InstructionSet::T32
                && len == 2
                && let Some(h) = self.halfword(at).filter(|&h| is_it(h))
            {
                it = [None; 4];
                for (slot, c) in it
                    .iter_mut()
                    .zip(it_conditions(u32::from(h >> 4), u32::from(h)))
                {
                    *slot = Some(c);
                }
            }
            let from = at;
            at += len;
            let Some(i) = i else { continue };
            if effects_of(i.opcode).form == Form::Literal {
                self.literal(&i, at, pc);
            } else if matches!(i.opcode, opcodes::ADR_A1 | opcodes::ADR_A2) {
                table = self.label(&i, pc).filter(|&t| t >= at);
            } else if i.opcode == opcodes::TBB_T1 || i.opcode == opcodes::TBH_T1 {
                // (Of the PC: right after it.)
                if bits(i.word(), 19, 16) == 15 {
                    at = self.branch_table(from, at, i.opcode == opcodes::TBH_T1);
                }
            } else if set == InstructionSet::A32
                && table == Some(at)
                && crate::isa::flow(&i, pc, None).target == Target::Indirect
            {
                at = self.word_table(from, at);
            }
        }
    }

    /// Where `i`'s label is, from the code's start, if it's in the code.
    fn label(&self, i: &EncodedInstruction, pc: u64) -> Option<usize> {
        let s = specs(i.opcode).iter().find(|s| s.kind == Kind::Label)?;
        let to = Layout::of(s.param).target(i.word(), pc, i.thumb());
        usize::try_from(to.checked_sub(self.address)?)
            .ok()
            .filter(|&t| t < self.code.len())
    }

    /// Notes the literal `i` (at `pc`) loads, if it's ahead (at or past
    /// offset `next`).
    fn literal(&mut self, i: &EncodedInstruction, next: usize, pc: u64) {
        let size = usize::from(effects_of(i.opcode).size);
        let Some(start) = self.label(i, pc).filter(|&t| t >= next && size != 0) else {
            return;
        };
        // (A byte's or halfword's pool is of words.)
        let start = start & !3;
        let end = start + size.max(4);
        // (One not all in the code is none of it.)
        if end > self.code.len() {
            return;
        }
        let k = self.literals.partition_point(|&l| l < (start, end));
        if self.literals.get(k) != Some(&(start, end)) {
            self.literals.insert(k, (start, end));
        }
    }

    /// The table of a TBB's or TBH's (at `from`) distances, at `at`:
    /// where it ends.
    fn branch_table(&mut self, from: usize, at: usize, halfwords: bool) -> usize {
        if !halfwords {
            return self.branch_table_in(from, at, 1, false);
        }
        match self.branch_table_in(from, at, 2, false) {
            end if end > at => end,
            _ => self.branch_table_in(from, at, 2, true),
        }
    }

    /// [`branch_table`](Self::branch_table), its distances of `size` bytes,
    /// big-endian if `big`.
    fn branch_table_in(&mut self, from: usize, at: usize, size: usize, big: bool) -> usize {
        let jump = self.address.wrapping_add(from as u64);
        let mut first = self.code.len();
        let mut entry = at;
        for _ in 0..MOST_ENTRIES {
            if entry + size > first {
                break;
            }
            let distance = if size == 2 {
                self.data_halfword(entry, big).map(usize::from)
            } else {
                self.code.get(entry).copied().map(usize::from)
            };
            let Some(to) = distance
                .map(|d| at + 2 * d)
                .filter(|&to| to > entry && to < self.code.len())
            else {
                break;
            };
            first = first.min(to);
            let to = self.address.wrapping_add(to as u64);
            self.cx.targets.push((jump, to));
            entry += size;
        }
        if entry == at {
            return at;
        }
        // (Its last byte's padding.)
        let end = entry.next_multiple_of(2).min(self.code.len());
        self.data(at, end);
        end
    }

    /// The table of words at `at`, each a distance from its start (or an
    /// address), that A32's jump at `from` goes by: where it ends.
    fn word_table(&mut self, from: usize, at: usize) -> usize {
        match self.word_table_in(from, at, false) {
            end if end > at => end,
            _ => self.word_table_in(from, at, true),
        }
    }

    /// [`word_table`](Self::word_table), its words big-endian if `big`.
    fn word_table_in(&mut self, from: usize, at: usize, big: bool) -> usize {
        let jump = self.address.wrapping_add(from as u64);
        let mut first = self.code.len();
        let mut entry = at;
        for _ in 0..MOST_ENTRIES {
            if entry + 4 > first {
                break;
            }
            let Some(w) = self.data_word(entry, big) else {
                break;
            };
            let inside = |to: usize| {
                (to > entry && to < self.code.len() && to.is_multiple_of(4)).then_some(to)
            };
            let absolute = || {
                let to = u64::from(w).checked_sub(self.address)?;
                inside(usize::try_from(to).ok()?)
            };
            let relative = at.checked_add(w as usize).and_then(inside);
            let Some(to) = relative.or_else(absolute) else {
                break;
            };
            first = first.min(to);
            let to = self.address.wrapping_add(to as u64);
            self.cx.targets.push((jump, to));
            entry += 4;
        }
        if entry > at {
            self.data(at, entry);
        }
        entry
    }
}
