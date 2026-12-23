//! Encoding: machine instructions back to words ([`turbonop_isa::Encode`]).
//!
//! An opcode's encodings are tried in order; for each, its operands'
//! symbols are solved for one by one, in the template's order, from the
//! word's fixed bits: a symbol of few bits by trying each value of the
//! bits it reads (the operand code itself says which matches: what
//! decoding computes is what encoding inverts), a wide one by inverting
//! its value (an immediate's scaling and offset, a label's distance, a
//! table's rows, a logical immediate's bitmask, a wide move's halfword);
//! each keeping every part solved before that reads the same bits (`<R>`
//! and `<extend>` share `option`). The word then has to decode to the
//! same opcode and operands (its `ne` pairs, UNDEFINED conditions, and
//! alias preferences hold), or the next encoding is tried. Bits no operand
//! reads are 0 (should-be bits as the architecture has them; Rt 31 where a
//! SYS alias has no `<Xt>`); where that doesn't decode back (an alias that
//! constrains bits it has no symbol for: LSL's imms), those few bits are
//! searched too.

use turbonop_isa::{
    Encode, EncodeError, Fixup, Lengths, Part, Reference, Relation, Resolver, Symbolizer,
};

use crate::access::Register;
use crate::machine::{ALL, MachineInstruction, MachineOperand};
use crate::operand::{
    AddressingMode, MAX_OPERANDS, OperandKind, Predication, arrangement, part_num, part_or_literal,
    part_text, prefix_letter, register, shift,
};
use crate::tables::{
    GENERAL, Kind, NONE, OpSpec, Piece, Semantics, Symbol, attr, encoding, encoding_range, opk,
    role, semantics, special, symbol, text, text_flag,
};
use crate::{Arm64, EncodedInstruction, Inst, Opcode};

/// Symbols reading at most this many unsettled bits are solved for by
/// trying each value of them.
const SEARCH_BITS: u32 = 10;

/// Bits no operand reads are searched for (where 0 doesn't decode back)
/// if there are at most this many.
const FREE_SEARCH_BITS: u32 = 8;

/// No operand (in an encoding's assignment of operands to its specs).
const UNASSIGNED: u8 = u8::MAX;

/// Where in an ARM64 instruction a reference's value goes. Every field is
/// in the instruction's word: a fixup's offset is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Field {
    /// B, BL: a 26-bit offset in words (bits 25:0), from the instruction.
    Branch26,
    /// B.cond, BC.cond, CBZ, CBNZ, LDR (literal), PRFM (literal), ...: a
    /// 19-bit offset in words (bits 23:5).
    Branch19,
    /// TBZ, TBNZ: a 14-bit offset in words (bits 18:5).
    Branch14,
    /// Another offset in words, `width` bits from bit `low` (`CB<cc>`'s 9).
    Relative {
        /// Its lowest bit.
        low: u8,
        /// How many bits.
        width: u8,
    },
    /// ADR: a 21-bit offset in bytes (immhi, bits 23:5; immlo, 30:29).
    Adr21,
    /// ADRP: a 21-bit offset in 4 KiB pages, from the instruction's page
    /// (as ADR's).
    Page21,
    /// ADD and SUB (immediate), LDR and STR (unsigned offset): 12 bits
    /// (21:10) of an address's low 12, in units of `1 << scale` bytes.
    Low12 {
        /// The log2 of the unit.
        scale: u8,
    },
    /// MOVZ, MOVN, MOVK: 16 bits (20:5), the reference's part says which
    /// of its value.
    MoveWide,
    /// Any other immediate a reference fills: as the instruction encodes
    /// the operand.
    Immediate,
}

/// A word an opcode's operands encode to: the word, its encoding (an index
/// into the tables), each operand's spec in it, and whether it decodes to
/// exactly the operands (not: to them and more, the defaults of operands
/// left out).
#[derive(Clone, Copy)]
pub(crate) struct Encoded {
    pub word: u32,
    pub index: u16,
    pub specs: [u8; MAX_OPERANDS],
    pub exact: bool,
}

/// The canonical word for `opcode` with operands `ops` (numbers, as
/// decoding at `place` gives them).
pub(crate) fn encode_operands(
    opcode: Opcode,
    ops: &[OperandKind],
    place: u64,
) -> Result<Encoded, EncodeError> {
    let mut error = EncodeError::InvalidOperands;
    for i in encoding_range(opcode) {
        match encode_part(opcode, i, ops, place) {
            Ok(e) => return Ok(e),
            Err(e @ (EncodeError::OutOfRange { .. } | EncodeError::Misaligned { .. }))
                if error == EncodeError::InvalidOperands =>
            {
                error = e;
            }
            Err(_) => {}
        }
    }
    Err(error)
}

/// Whether a (decoded) operand of this kind can be `spec`'s.
fn kind_fits(spec: &OpSpec, o: &OperandKind) -> bool {
    use OperandKind as K;
    let value = spec
        .parts
        .iter()
        .find(|p| p.0 == role::VALUE && p.1 != NONE)
        .map(|p| symbol(usize::from(p.1)));
    let label = value.is_some_and(|s| matches!(s.kind, Kind::Label));
    let condition = value.is_some_and(|s| s.has(attr::CONDITION));
    match spec.kind {
        opk::REG => matches!(o, K::Register(_)),
        opk::LIST => matches!(o, K::List(_)),
        opk::IMM | opk::FPIMM if label => matches!(o, K::Label(_)),
        opk::IMM | opk::FPIMM if condition => matches!(o, K::Condition(_)),
        opk::IMM | opk::FPIMM => {
            matches!(o, K::Immediate(_) | K::FloatImmediate(_) | K::Name(_))
        }
        opk::COND => matches!(o, K::Condition(_)),
        opk::SHIFT => matches!(o, K::Shift(..)),
        opk::MUL => matches!(o, K::Multiplier(_)),
        opk::MEM => matches!(o, K::Memory(_)),
        opk::ZA => matches!(o, K::Za(_) | K::Register(_)),
        opk::SYSREG => matches!(o, K::SystemRegister(_)),
        _ => matches!(
            o,
            K::Name(_) | K::Immediate(_) | K::FloatImmediate(_) | K::ZaTiles(_)
        ),
    }
}

/// `ops` in encoding `index` of `opcode`.
fn encode_part(
    opcode: Opcode,
    index: usize,
    ops: &[OperandKind],
    place: u64,
) -> Result<Encoded, EncodeError> {
    let e = encoding(index);
    let specs = semantics(index);
    // Each operand the next spec it can be; the specs between, left out.
    let mut assigned = [UNASSIGNED; 16];
    let mut spec_of = [0u8; MAX_OPERANDS];
    if specs.spec_count() > assigned.len() || ops.len() > MAX_OPERANDS {
        return Err(EncodeError::InvalidOperands);
    }
    let mut j = 0;
    for (k, spec) in specs.specs().enumerate() {
        if j < ops.len() && kind_fits(spec, &ops[j]) {
            assigned[k] = j as u8;
            spec_of[j] = k as u8;
            j += 1;
        }
    }
    if j < ops.len() {
        return Err(EncodeError::InvalidOperands);
    }
    let mut s = Solver {
        index: index as u16,
        word: e.value | (e.should.1 & !e.mask) | (e.defaults & !e.mask & !e.should.0),
        fixed: e.mask | e.should.0,
        touched: 0,
        place,
        specs,
        ops,
        constraints: [Constraint::default(); MAX_CONSTRAINTS],
        count: 0,
    };
    for (k, &a) in assigned.iter().enumerate().take(specs.spec_count()) {
        match a {
            UNASSIGNED => s.solve_absent(k),
            j => s.solve_operand(k, j)?,
        }
    }
    let encoded = |word: u32, exact: bool| Encoded {
        word,
        index: index as u16,
        specs: spec_of,
        exact,
    };
    if let Some((exact, _)) = verify(opcode, s.word, place, ops) {
        return Ok(encoded(s.word, exact));
    }
    // Bits no operand reads, where 0 doesn't decode back.
    let free = !(s.fixed | s.touched);
    if free.count_ones() <= FREE_SEARCH_BITS {
        let mut c = free & free.wrapping_neg();
        while c != 0 {
            if let Some((exact, _)) = verify(opcode, s.word ^ c, place, ops) {
                return Ok(encoded(s.word ^ c, exact));
            }
            c = c.wrapping_sub(free) & free;
        }
    }
    Err(EncodeError::InvalidOperands)
}

/// Whether `word` decodes (at `place`) to `opcode` and `ops`: `Some(true)`
/// exactly, `Some(false)` with more operands after them (the defaults of
/// operands `ops` leaves out), `None` not; with the encoding it decodes as.
pub(crate) fn verify(
    opcode: Opcode,
    word: u32,
    place: u64,
    ops: &[OperandKind],
) -> Option<(bool, u16)> {
    let mut i = crate::decode(word).ok()?;
    if i.opcode() != opcode {
        // An encoding an alias of it is preferred for (`movz x0, #1`,
        // which decodes as MOV): as it decodes the word.
        let base = crate::base_encoding(word)?;
        i = EncodedInstruction {
            bytes: word.to_le_bytes(),
            encoding: base,
        };
        if i.opcode() != opcode || !crate::format::is_valid(&i.at(place)) {
            return None;
        }
    }
    let decoded = i.at(place).machine_operands();
    let decoded = decoded.kinds();
    let same = |n: usize| decoded.iter().zip(ops).take(n).all(|(a, b)| a == b);
    if decoded.len() == ops.len() && same(ops.len()) {
        Some((true, i.encoding))
    } else if decoded.len() > ops.len() && same(ops.len()) {
        Some((false, i.encoding))
    } else {
        None
    }
}

/// The most constraints (operands' parts solved for) a word keeps.
const MAX_CONSTRAINTS: usize = 64;

/// A part of an operand solved for (or an operand left out: `part`
/// [`ABSENT`]), which later symbols that read its bits must keep.
#[derive(Clone, Copy, Default)]
struct Constraint {
    spec: u8,
    part: u8,
    operand: u8,
    /// The bits its symbol reads.
    owned: u32,
}

/// A [`Constraint`]'s part: the operand is left out.
const ABSENT: u8 = u8::MAX;

/// A word being solved for: its bits so far; which are the encoding's
/// (fixed and should-be bits) and which a symbol has been solved for; and
/// what the solved parts are (each later symbol keeps them).
struct Solver<'a> {
    index: u16,
    word: u32,
    fixed: u32,
    touched: u32,
    place: u64,
    specs: &'static Semantics,
    ops: &'a [OperandKind],
    constraints: [Constraint; MAX_CONSTRAINTS],
    count: usize,
}

impl Solver<'_> {
    /// The instruction `word` is in this encoding, at the place.
    fn at(&self, word: u32) -> Inst {
        EncodedInstruction {
            bytes: word.to_le_bytes(),
            encoding: self.index,
        }
        .at(self.place)
    }

    /// Whether `inst` keeps every solved part that reads any of `bits`.
    fn keeps(&self, inst: &Inst, bits: u32) -> bool {
        self.constraints[..self.count]
            .iter()
            .filter(|c| c.owned & bits != 0)
            .all(|c| {
                let Some(spec) = self.specs.spec(usize::from(c.spec)) else {
                    return false;
                };
                if c.part == ABSENT {
                    return inst.operand(spec).is_none();
                }
                self.ops
                    .get(usize::from(c.operand))
                    .is_some_and(|want| part_matches(inst, spec, usize::from(c.part), want))
            })
    }

    /// Records a part solved for.
    fn keep(&mut self, spec: usize, part: u8, operand: u8, owned: u32) {
        self.touched |= owned;
        if let Some(c) = self.constraints.get_mut(self.count) {
            *c = Constraint {
                spec: spec as u8,
                part,
                operand,
                owned,
            };
            self.count += 1;
        }
    }

    /// Solves for the symbols of spec `k`, operand `j`.
    fn solve_operand(&mut self, k: usize, j: u8) -> Result<(), EncodeError> {
        let spec = self.specs.spec(k).ok_or(EncodeError::InvalidOperands)?;
        let want = &self.ops[usize::from(j)];
        for (p, &(_, s, _)) in spec.parts.iter().enumerate() {
            if s == NONE {
                continue;
            }
            let target = part_target(spec, p, want);
            let owned = symbol(usize::from(s)).owned;
            let check = |inst: &Inst| part_matches(inst, spec, p, want);
            self.solve(s, &check, target, j)?;
            self.keep(k, p as u8, j, owned);
        }
        Ok(())
    }

    /// Spec `k`, an operand left out: a value of its symbols that leaves it
    /// out, if one does (if none, the default, 0, which decodes to its
    /// default).
    fn solve_absent(&mut self, k: usize) {
        let Some(spec) = self.specs.spec(k) else {
            return;
        };
        for &(_, s, _) in spec.parts {
            if s == NONE {
                continue;
            }
            let sym = symbol(usize::from(s));
            let free = sym.owned & !self.fixed;
            if free.count_ones() > SEARCH_BITS {
                continue;
            }
            let mut c = 0u32;
            loop {
                let word = (self.word & !free) | c;
                let inst = self.at(word);
                if inst.operand(spec).is_none() && self.keeps(&inst, free) {
                    self.word = word;
                    self.keep(k, ABSENT, 0, sym.owned);
                    return;
                }
                c = c.wrapping_sub(free) & free;
                if c == 0 {
                    break;
                }
            }
        }
    }

    /// Sets symbol `s`'s bits so that `check` holds (and every part solved
    /// for before still does): operand `j`'s part, whose number (if it is
    /// one) is `target`.
    fn solve(
        &mut self,
        s: u16,
        check: &dyn Fn(&Inst) -> bool,
        target: Option<i64>,
        j: u8,
    ) -> Result<(), EncodeError> {
        let sym = symbol(usize::from(s));
        let free = sym.owned & !self.fixed;
        let check = |inst: &Inst| check(inst) && self.keeps(inst, free);
        if free.count_ones() <= SEARCH_BITS {
            let mut c = 0u32;
            loop {
                let word = (self.word & !free) | c;
                if check(&self.at(word)) {
                    self.word = word;
                    return Ok(());
                }
                c = c.wrapping_sub(free) & free;
                if c == 0 {
                    break;
                }
            }
            return Err(self.why(sym, target, j));
        }
        // Wide: inverted.
        let mut word = self.word;
        if let Some((p, v)) = sym.when()
            && !put(p, v, &mut word)
        {
            return Err(EncodeError::InvalidOperands);
        }
        let kind = encoding(usize::from(self.index)).special & special::KIND;
        let (word, bits) = match target {
            None => (self.rows(sym, word, &check, None)?, 0),
            Some(n)
                if sym.has(attr::MAY_SPECIAL)
                    && sym.has(attr::IMM)
                    && (kind == special::MOVZ || kind == special::MOVN) =>
            {
                let w = self.wide_move(word, n, kind == special::MOVN, &check, j)?;
                (w, 0x007F_FFE0)
            }
            Some(n) if matches!(sym.kind, Kind::Bitmask) => self.bitmask(word, n, &check, j)?,
            Some(n) if sym.table().is_some() => (self.rows(sym, word, &check, Some(n))?, 0),
            Some(n) => (self.number(sym, word, n, &check, j)?, 0),
        };
        self.word = word;
        self.touched |= bits;
        Ok(())
    }

    /// A number's field (an immediate's, a label's distance, an offset's).
    fn number(
        &self,
        sym: &Symbol,
        mut word: u32,
        n: i64,
        check: &dyn Fn(&Inst) -> bool,
        j: u8,
    ) -> Result<u32, EncodeError> {
        let n = if matches!(sym.kind, Kind::Label) {
            // (A label's value is its distance from the instruction, or
            // from its page.)
            let base = if sym.has(attr::PAGE) {
                self.place & !0xFFF
            } else {
                self.place
            };
            n.wrapping_sub(base as i64)
        } else {
            n
        };
        let pieces = sym.value().map_or(sym.encoded(), |v| v.pieces);
        let raw = invert(sym, n, j)?;
        if !put(pieces, raw, &mut word) {
            return Err(EncodeError::OutOfRange { operand: j });
        }
        if check(&self.at(word)) {
            Ok(word)
        } else {
            Err(EncodeError::OutOfRange { operand: j })
        }
    }

    /// Why no value of `sym`'s bits gives `target`: out of range or
    /// misaligned (a number), or no such value (anything else).
    fn why(&self, sym: &Symbol, target: Option<i64>, j: u8) -> EncodeError {
        let Some(n) = target else {
            return EncodeError::InvalidOperands;
        };
        if sym.table().is_some() {
            return EncodeError::InvalidOperands;
        }
        match sym.value() {
            Some(v)
                if v.mul > 1
                    && n.wrapping_sub(v.add).checked_rem(v.mul) != Some(0)
                    && v.modulo == 0 =>
            {
                EncodeError::Misaligned { operand: j }
            }
            _ => EncodeError::OutOfRange { operand: j },
        }
    }

    /// A table symbol whose key is wide: each row in turn (its
    /// don't-care bits 0; a computed row's bits from `target`), then,
    /// where no row matches, `target` as its field (an unnamed value).
    fn rows(
        &self,
        sym: &Symbol,
        word: u32,
        check: &dyn Fn(&Inst) -> bool,
        target: Option<i64>,
    ) -> Result<u32, EncodeError> {
        let Some(t) = sym.table() else {
            return Err(EncodeError::InvalidOperands);
        };
        for &(_, row, _, expr, mul, add, _, _) in t.rows {
            let mut w = word;
            if !put(t.key, row, &mut w) {
                continue;
            }
            if !expr.is_empty() {
                let Some(n) = target else { continue };
                let d = n.wrapping_sub(add);
                if d.checked_rem(mul) != Some(0) {
                    continue;
                }
                let Some(x) = d.checked_div(mul) else {
                    continue;
                };
                if x < 0 || !put(expr, x as u64, &mut w) {
                    continue;
                }
            }
            if check(&self.at(w)) {
                return Ok(w);
            }
        }
        if let Some(n) = target
            && n >= 0
        {
            let mut w = word;
            if put(sym.encoded(), n as u64, &mut w) && check(&self.at(w)) {
                return Ok(w);
            }
        }
        Err(EncodeError::InvalidOperands)
    }

    /// MOV (wide immediate): `n` as a halfword and its position (`movn`:
    /// its inverse).
    fn wide_move(
        &self,
        word: u32,
        n: i64,
        inverted: bool,
        check: &dyn Fn(&Inst) -> bool,
        j: u8,
    ) -> Result<u32, EncodeError> {
        let v = if inverted { !(n as u64) } else { n as u64 };
        let halves = if word >> 31 == 1 { 4 } else { 2 };
        for hw in 0..halves {
            if v & !(0xFFFFu64 << (16 * hw)) != 0 {
                continue;
            }
            let imm16 = ((v >> (16 * hw)) & 0xFFFF) as u32;
            let w = (word & !0x007F_FFE0) | (hw << 21) | (imm16 << 5);
            if check(&self.at(w)) {
                return Ok(w);
            }
        }
        Err(EncodeError::OutOfRange { operand: j })
    }

    /// A logical immediate: `n` as N:immr:imms (general forms: of the
    /// register's size; SVE's: of an element size, the value of one
    /// element).
    fn bitmask(
        &self,
        word: u32,
        n: i64,
        check: &dyn Fn(&Inst) -> bool,
        j: u8,
    ) -> Result<(u32, u32), EncodeError> {
        let general = encoding(usize::from(self.index)).class == GENERAL;
        let (n_at, immr_at, imms_at) = if general { (22, 16, 10) } else { (17, 11, 5) };
        let fields = (1u32 << n_at) | (0x3F << immr_at) | (0x3F << imms_at);
        let sizes: &[u32] = if general {
            if word >> 31 == 1 { &[64] } else { &[32] }
        } else {
            &[8, 16, 32, 64]
        };
        for &size in sizes {
            let v = n as u64;
            if size < 64 && v >> size != 0 {
                continue;
            }
            // The element, repeated over 64 bits.
            let mut r = v;
            let mut s = size;
            while s < 64 {
                r |= r << s;
                s *= 2;
            }
            let Some((nb, immr, imms)) = bitmask_fields(r) else {
                continue;
            };
            let w = (word & !fields) | (nb << n_at) | (immr << immr_at) | (imms << imms_at);
            if check(&self.at(w)) {
                return Ok((w, fields));
            }
        }
        Err(EncodeError::OutOfRange { operand: j })
    }
}

/// Writes `v` into `pieces` (most significant first) of `w`: `false` if
/// it doesn't fit, or disagrees with a literal piece.
fn put(pieces: &[Piece], mut v: u64, w: &mut u32) -> bool {
    for p in pieces.iter().rev() {
        match *p {
            Piece::Bits(h, l) => {
                let n = h - l + 1;
                let m = ((1u64 << n) - 1) as u32;
                *w = (*w & !(m << l)) | (((v as u32) & m) << l);
                v >>= n;
            }
            Piece::Lit(x, n) => {
                if v & ((1u64 << n) - 1) != x {
                    return false;
                }
                v >>= n;
            }
        }
    }
    v == 0
}

/// The field value whose number (`number(sym)`) is `n`.
fn invert(sym: &Symbol, n: i64, j: u8) -> Result<u64, EncodeError> {
    let out = EncodeError::OutOfRange { operand: j };
    let Some(v) = sym.value() else {
        let width: u32 = sym
            .encoded()
            .iter()
            .map(|p| match *p {
                Piece::Bits(h, l) => h - l + 1,
                Piece::Lit(_, n) => n,
            })
            .sum();
        return if n >= 0 && (width >= 64 || (n as u64) >> width == 0) {
            Ok(n as u64)
        } else {
            Err(out)
        };
    };
    if v.modulo != 0 || v.mul == 0 {
        return Err(EncodeError::InvalidOperands);
    }
    let x = n.checked_sub(v.add).ok_or(out)?;
    if x.checked_rem(v.mul).ok_or(out)? != 0 {
        return Err(EncodeError::Misaligned { operand: j });
    }
    let mut x = x.checked_div(v.mul).ok_or(out)?;
    if v.sub_from != 0 {
        x = v.sub_from.checked_sub(x).ok_or(out)?;
    }
    let width = v.width;
    let fits = if width >= 64 {
        true
    } else if v.signed {
        let half = 1i64 << (width - 1);
        (-half..half).contains(&x)
    } else {
        x >= 0 && x >> width == 0
    };
    if !fits {
        return Err(out);
    }
    Ok(if width >= 64 {
        x as u64
    } else {
        (x as u64) & ((1u64 << width) - 1)
    })
}

/// A 64-bit logical immediate's N, immr, and imms (the smallest element
/// that repeats to it), if it is one.
fn bitmask_fields(v: u64) -> Option<(u32, u32, u32)> {
    if v == 0 || v == u64::MAX {
        return None;
    }
    let mut size = 64u32;
    while size > 2 {
        let half = size / 2;
        let m = (1u64 << half) - 1;
        if v & m != (v >> half) & m {
            break;
        }
        size = half;
    }
    let mask = if size == 64 {
        u64::MAX
    } else {
        (1u64 << size) - 1
    };
    let element = v & mask;
    let ones = element.count_ones();
    let run = if ones == 64 {
        u64::MAX
    } else {
        (1u64 << ones) - 1
    };
    let ror = |x: u64, r: u32| {
        if r == 0 {
            x
        } else {
            ((x >> r) | (x << (size - r))) & mask
        }
    };
    let immr = (0..size).find(|&r| ror(run, r) == element)?;
    let imms = ((!(size - 1) << 1) & 0x3F) | (ones - 1);
    Some((u32::from(size == 64), immr, imms))
}

/// A register's prefix letter (`<R>`'s `W` or `X`, `<V>`'s `B` to `Q`).
fn letter(r: Register) -> Option<u8> {
    Some(match r {
        Register::X(_) | Register::Xzr | Register::Sp => b'X',
        Register::W(_) | Register::Wzr | Register::Wsp => b'W',
        Register::B(_) => b'B',
        Register::H(_) => b'H',
        Register::S(_) => b'S',
        Register::D(_) => b'D',
        Register::Q(_) => b'Q',
        Register::V(_) => b'V',
        Register::Z(_) => b'Z',
        Register::P(_) => b'P',
        _ => return None,
    })
}

/// A list register's number, and how many there are (as operand.rs's
/// list code numbers them).
fn list_number(r: Register) -> Option<(u32, u32)> {
    match r {
        Register::V(n)
        | Register::Q(n)
        | Register::D(n)
        | Register::Z(n)
        | Register::X(n)
        | Register::W(n) => Some((u32::from(n), 32)),
        Register::P(n) | Register::Pn(n) => Some((u32::from(n), 16)),
        Register::Xzr | Register::Wzr => Some((31, 32)),
        _ => None,
    }
}

/// A ZA tile's number, as a part gives it.
fn tile(inst: &Inst, s: u16, l: u16) -> Option<u8> {
    if s == NONE {
        text(l)?.small
    } else {
        part_num(inst, s, l).map(|n| n as u8)
    }
}

/// The number part `k` of `spec` has for `want` (an immediate's value, a
/// label's address, a memory operand's offset, ...), where it is a number.
fn part_target(spec: &OpSpec, k: usize, want: &OperandKind) -> Option<i64> {
    let role = spec.parts.get(k)?.0;
    match (role, want) {
        (role::VALUE, OperandKind::Immediate(n)) => Some(*n),
        #[allow(clippy::cast_possible_wrap)] // An address's bits.
        (role::VALUE, OperandKind::Label(t)) => Some(*t as i64),
        (role::VALUE, OperandKind::Multiplier(n)) => Some(i64::from(*n)),
        (role::VALUE, OperandKind::ZaTiles(n)) => Some(i64::from(*n)),
        (role::VALUE, OperandKind::SystemRegister(r)) => [r.op0, r.op1, r.crn, r.crm, r.op2]
            .get(k)
            .map(|&f| i64::from(f)),
        (role::OFFSET, OperandKind::Memory(m)) => Some(m.displacement),
        (role::AMOUNT, OperandKind::Shift(_, a)) => Some(i64::from(*a)),
        (role::LANE, OperandKind::Register(r)) => r.lane.map(i64::from),
        (role::ZAOFF, OperandKind::Za(z)) => Some(i64::from(z.offset)),
        _ => None,
    }
}

/// Whether part `k` of `spec`, in `inst`, is as `want` (that operand) has
/// it: what operand.rs's `operand` makes of that part, compared with the
/// same field of `want`.
fn part_matches(inst: &Inst, spec: &OpSpec, k: usize, want: &OperandKind) -> bool {
    let parts = spec.parts;
    let Some(&(r, s, l)) = parts.get(k) else {
        return false;
    };
    let find = |x: u8| parts.iter().find(|p| p.0 == x).map(|&(_, s, l)| (s, l));
    let amount_after = parts[k + 1..].iter().any(|p| p.0 == role::AMOUNT);
    match (spec.kind, want) {
        (opk::REG, OperandKind::Register(w)) => match r {
            role::PREFIX => prefix_letter(inst, s, l) == letter(w.register),
            role::REG => {
                let prefix = find(role::PREFIX).and_then(|(s, l)| prefix_letter(inst, s, l));
                match (register(inst, s, l, prefix), w.register) {
                    (Some(Register::ZaTile(_, a)), Register::ZaTile(_, b))
                        if find(role::ARR).is_some() =>
                    {
                        a == b
                    }
                    (got, x) => got == Some(x),
                }
            }
            role::ARR => arrangement(inst, s, l) == w.arrangement,
            role::LANE => part_num(inst, s, l).map(|n| n as u8) == w.lane,
            role::PRED => {
                part_or_literal(inst, s, l).map_or(Predication::None, |t| t.predication)
                    == w.predication
            }
            role::ZAINDEX => w
                .select
                .is_some_and(|(x, _)| register(inst, s, l, None) == Some(x)),
            role::ZAOFF => w
                .select
                .is_some_and(|(_, o)| part_num(inst, s, l).map(|n| n as u8) == Some(o)),
            _ => true,
        },
        (opk::LIST, OperandKind::List(w)) => {
            let before = parts[..k].iter().filter(|p| p.0 == role::REG).count() as u32;
            let nth = |n: u32| {
                let got = register(inst, s, l, None).and_then(list_number);
                let first = list_number(w.first);
                matches!((got, first), (Some((g, _)), Some((f, m))) if g == (f + n) % m)
            };
            match r {
                role::REG if before == 0 => register(inst, s, l, None) == Some(w.first),
                role::REG => nth(before * u32::from(w.stride)),
                role::RANGE => nth(u32::from(w.count).wrapping_sub(1)),
                role::ARR => arrangement(inst, s, l) == w.arrangement,
                role::LANE => part_num(inst, s, l).map(|n| n as u8) == w.lane,
                _ => true,
            }
        }
        (opk::MEM, OperandKind::Memory(w)) => match r {
            role::REG => register(inst, s, l, None) == Some(w.base),
            role::ARR => {
                // (The base's arrangement: an arrangement right after it.)
                let last = parts[..k].iter().rev().find(|p| p.0 != role::ARR);
                if last.is_some_and(|p| p.0 == role::REG) {
                    arrangement(inst, s, l) == w.base_arrangement
                } else {
                    true
                }
            }
            role::INDEX => {
                let got = register(inst, s, l, None);
                match w.index {
                    Some(x) => got == Some(x),
                    None => w.mode == AddressingMode::PostIndex && got == Some(Register::Xzr),
                }
            }
            role::OFFSET => part_num(inst, s, l).unwrap_or(0) == w.displacement,
            role::SHIFT => {
                let got = shift(inst, s, l);
                if amount_after {
                    got.map(|g| g.0) == w.index_shift.map(|g| g.0)
                } else {
                    got == w.index_shift
                }
            }
            role::AMOUNT => match w.index_shift {
                Some((_, a)) => part_num(inst, s, l).unwrap_or(0) as u8 == a,
                None => true,
            },
            _ => true,
        },
        (opk::SHIFT, OperandKind::Shift(kind, amount)) => match r {
            role::SHIFT => {
                let got = shift(inst, s, l);
                if amount_after {
                    got.map(|g| g.0) == Some(*kind)
                } else {
                    got == Some((*kind, *amount))
                }
            }
            role::AMOUNT => part_num(inst, s, l).unwrap_or(0) as u8 == *amount,
            _ => true,
        },
        (opk::ZA, OperandKind::Register(w)) => match (r, w.register) {
            (role::TILE, Register::ZaTile(_, t)) => tile(inst, s, l) == Some(t),
            (role::ARR, Register::ZaTile(e, _)) => {
                arrangement(inst, s, l).map(|a| a.element) == Some(e)
            }
            _ => true,
        },
        (opk::ZA, OperandKind::Za(z)) => match r {
            role::TILE => tile(inst, s, l) == z.tile,
            role::ARR => arrangement(inst, s, l).map(|a| a.element) == z.element,
            role::HV => {
                part_text(inst, s, l).map(|t| t.flags & text_flag::VERTICAL != 0) == z.vertical
            }
            role::ZAINDEX => register(inst, s, l, None) == Some(z.index),
            role::ZAOFF => part_num(inst, s, l).unwrap_or(0) as u16 == z.offset,
            role::ZALAST => part_num(inst, s, l).map(|n| n as u16) == z.last,
            _ => true,
        },
        (opk::SYSREG, OperandKind::SystemRegister(w)) => {
            let fields = [w.op0, w.op1, w.crn, w.crm, w.op2];
            fields
                .get(k)
                .is_some_and(|&f| part_num(inst, s, l).map(|n| n as u8) == Some(f))
        }
        // One part: the operand as decoding makes it.
        _ => inst.operand(spec).as_ref() == Some(want),
    }
}

/// The spec of an operand of encoding `index`, and the symbol of the
/// part that holds its number (a label's, an immediate's, a memory
/// operand's offset's).
fn number_symbol(index: u16, spec: u8) -> Option<&'static Symbol> {
    let spec = semantics(usize::from(index)).spec(usize::from(spec))?;
    let part = spec
        .parts
        .iter()
        .find(|p| (p.0 == role::VALUE || p.0 == role::OFFSET) && p.1 != NONE)?;
    Some(symbol(usize::from(part.1)))
}

/// The field a reference in `sym`'s bits is, in encoding `index`.
fn field_of(sym: &Symbol, index: u16) -> Field {
    if matches!(sym.kind, Kind::Label) {
        // (A label behind the instruction only, AUTIASPPC's: as encoded.)
        if sym.value().is_some_and(|v| v.mul <= 0) {
            return Field::Immediate;
        }
        return match sym.owned {
            0x03FF_FFFF => Field::Branch26,
            0x00FF_FFE0 => Field::Branch19,
            0x0007_FFE0 => Field::Branch14,
            0x60FF_FFE0 if sym.has(attr::PAGE) => Field::Page21,
            0x60FF_FFE0 => Field::Adr21,
            o => Field::Relative {
                low: o.trailing_zeros() as u8,
                width: o.count_ones() as u8,
            },
        };
    }
    match sym.owned {
        0x003F_FC00 if sym.table().is_none() => Field::Low12 {
            scale: sym
                .value()
                .map_or(0, |v| v.mul.max(1).trailing_zeros() as u8),
        },
        // (Not MOV's, whose value is the halfword shifted.)
        0x001F_FFE0
            if sym.table().is_none()
                && !matches!(
                    encoding(usize::from(index)).special & special::KIND,
                    special::MOVZ | special::MOVN
                ) =>
        {
            Field::MoveWide
        }
        _ => Field::Immediate,
    }
}

/// Whether a field's number is a relocation's, where one may be: what
/// `machine_instruction` asks a symbolizer about.
fn relocatable(field: Field) -> bool {
    matches!(field, Field::Low12 { .. } | Field::MoveWide)
}

/// The bits of a reference's value its part takes (absolute fields).
fn part_of(part: Part, v: i64, j: u8) -> Result<i64, EncodeError> {
    match part {
        Part::Whole => Ok(v),
        Part::PageOffset => Ok(v & 0xFFF),
        Part::Bits {
            shift,
            width,
            adjusted,
            checked,
        } => {
            if shift >= 64 || width == 0 || width > 64 {
                return Err(EncodeError::InvalidOperands);
            }
            let x = if adjusted && shift > 0 {
                v.wrapping_add(1i64 << (shift - 1))
            } else {
                v
            };
            let high = x >> shift;
            if checked && width < 64 {
                let unsigned = (high as u64) >> width == 0;
                let signed = (high >> (width - 1)) == 0 || (high >> (width - 1)) == -1;
                if !unsigned && !signed {
                    return Err(EncodeError::OutOfRange { operand: j });
                }
            }
            Ok(if width >= 64 {
                high
            } else {
                high & ((1i64 << width) - 1)
            })
        }
        _ => Err(EncodeError::InvalidOperands),
    }
}

/// Whether a PC-relative field can hold a reference so related: an
/// address of some kind.
fn addresslike(r: &Reference) -> bool {
    matches!(
        r.relation,
        Relation::Address | Relation::GotEntry | Relation::ProcedureLinkage | Relation::Tls(_)
    )
}

/// A machine instruction's operands as numbers, its reference unresolved
/// (at place 0: a label 0, a distance of 0; an immediate or offset 0); and
/// its reference, which operand that is, and whether it is an address the
/// instruction computes from its own.
fn numbers(
    operands: &[MachineOperand],
    out: &mut [OperandKind; MAX_OPERANDS],
) -> Result<Option<(u8, Reference, bool)>, EncodeError> {
    let mut reference = None;
    let mut refer = |j: usize, r: Reference, relative: bool| {
        if reference.is_some() {
            return Err(EncodeError::InvalidOperands);
        }
        reference = Some((j as u8, r, relative));
        Ok(())
    };
    for (j, o) in operands.iter().enumerate().take(MAX_OPERANDS) {
        out[j] = match *o {
            MachineOperand::Register(r) => OperandKind::Register(r),
            MachineOperand::List(l) => OperandKind::List(l),
            MachineOperand::Immediate(v) => OperandKind::Immediate(v),
            MachineOperand::FloatImmediate(b) => OperandKind::FloatImmediate(f64::from_bits(b)),
            MachineOperand::Address(r) => {
                if !addresslike(&r) || !matches!(r.part, Part::Whole | Part::Page) {
                    return Err(EncodeError::InvalidOperands);
                }
                refer(j, r, true)?;
                OperandKind::Label(0)
            }
            MachineOperand::Reference(r) => {
                refer(j, r, false)?;
                OperandKind::Immediate(0)
            }
            MachineOperand::MemoryReference(mut mem, r) => {
                refer(j, r, false)?;
                mem.displacement = 0;
                OperandKind::Memory(mem)
            }
            MachineOperand::Condition(c) => OperandKind::Condition(c),
            MachineOperand::Shift(k, a) => OperandKind::Shift(k, a),
            MachineOperand::Multiplier(n) => OperandKind::Multiplier(n),
            MachineOperand::Memory(mem) => OperandKind::Memory(mem),
            MachineOperand::Za(z) => OperandKind::Za(z),
            MachineOperand::ZaTiles(t) => OperandKind::ZaTiles(t),
            MachineOperand::SystemRegister(s) => OperandKind::SystemRegister(s),
            MachineOperand::Name(n) => OperandKind::Name(n),
        };
    }
    Ok(reference)
}

/// `opcode` with `operands` as a machine instruction: encoded (its
/// reference's field 0), with the bits `toggled` where they still hold.
pub(crate) fn build(
    opcode: Opcode,
    operands: &[MachineOperand],
    toggled: u32,
) -> Result<MachineInstruction, EncodeError> {
    if operands.len() > MAX_OPERANDS {
        return Err(EncodeError::InvalidOperands);
    }
    let mut kinds = [OperandKind::Immediate(0); MAX_OPERANDS];
    let reference = numbers(operands, &mut kinds)?;
    let kinds = &kinds[..operands.len()];
    let e = encode_operands(opcode, kinds, 0)?;
    let mut instruction = EncodedInstruction {
        bytes: e.word.to_le_bytes(),
        encoding: e.index,
    };
    let mut specs = e.specs;
    // The choices, where they still hold.
    if toggled != 0
        && let Some((exact, index)) = verify(opcode, e.word ^ toggled, 0, kinds)
        && exact == e.exact
    {
        instruction = EncodedInstruction {
            bytes: (e.word ^ toggled).to_le_bytes(),
            encoding: index,
        };
        if index != e.index {
            specs = instruction.at(0).machine_operands().specs;
        }
    }
    let mut referring = 0;
    if let Some((j, r, relative)) = reference {
        let spec = specs[usize::from(j)];
        let sym = number_symbol(instruction.encoding, spec).ok_or(EncodeError::InvalidOperands)?;
        // A PC-relative reference's part must be the field's (`adrp`'s a
        // page, the others whole).
        if relative
            && (field_of(sym, instruction.encoding) == Field::Page21) != (r.part == Part::Page)
        {
            return Err(EncodeError::InvalidOperands);
        }
        referring = j | (spec << 4);
    }
    Ok(MachineInstruction {
        reference: reference.map(|r| r.1),
        instruction,
        len: if e.exact { ALL } else { operands.len() as u8 },
        referring,
    })
}

/// The canonical word of `m`'s operands (its reference's field 0).
pub(crate) fn canonical(m: &MachineInstruction) -> Result<u32, EncodeError> {
    let numbers = m.instruction.at(0).machine_operands();
    let len = if m.len == ALL {
        numbers.len
    } else {
        usize::from(m.len).min(numbers.len)
    };
    encode_operands(m.opcode(), &numbers.kinds[..len], 0).map(|e| e.word)
}

/// The spec (and its index) and number symbol of the operand of encoding
/// `index` that can be a reference (a label, or a field a relocation
/// fills): at most one is.
fn reference_spec(index: u16) -> Option<(usize, &'static OpSpec, &'static Symbol)> {
    semantics(usize::from(index))
        .specs()
        .enumerate()
        .find_map(|(k, spec)| {
            let part = spec
                .parts
                .iter()
                .find(|p| (p.0 == role::VALUE || p.0 == role::OFFSET) && p.1 != NONE)?;
            let sym = symbol(usize::from(part.1));
            (matches!(sym.kind, Kind::Label) || relocatable(field_of(sym, index)))
                .then_some((k, spec, sym))
        })
}

/// `inst`'s word with symbol `sym`'s value bits 0, if that makes the
/// operand of `spec` the unresolved number (a label at place 0, 0).
fn zeroed(inst: EncodedInstruction, spec: &OpSpec, sym: &Symbol) -> Option<u32> {
    let pieces = sym.value().map_or(sym.encoded(), |v| v.pieces);
    let mask = pieces.iter().fold(0u32, |m, p| match *p {
        Piece::Bits(h, l) => m | ((((1u64 << (h - l + 1)) - 1) as u32) << l),
        Piece::Lit(..) => m,
    });
    let word = inst.word() & !mask;
    let zero = EncodedInstruction {
        bytes: word.to_le_bytes(),
        encoding: inst.encoding,
    };
    match zero.at(0).operand(spec)? {
        OperandKind::Label(0) | OperandKind::Immediate(0) => Some(word),
        OperandKind::Memory(m) if m.displacement == 0 => Some(word),
        _ => None,
    }
}

impl Encode for Arm64 {
    type MachineInstruction = MachineInstruction;
    type Field = Field;

    /// Its operands; a label (a branch's target, `adr`'s, `adrp`'s page,
    /// a literal's) is the reference `symbols.number` gives at the
    /// instruction (a relocation there), else `symbols.address` of the
    /// address (`adrp`'s: [`Part::Page`]); an `add`/`sub` or load and
    /// store's 12-bit immediate, and a wide move's 16, a reference where
    /// `symbols.number` gives one. (Every field is in the word: `number`'s
    /// place is the instruction's.)
    fn machine_instruction<S: Symbolizer + ?Sized>(
        &self,
        _: &(),
        i: &EncodedInstruction,
        place: u64,
        symbols: &S,
    ) -> MachineInstruction {
        let mut m = MachineInstruction {
            reference: None,
            instruction: *i,
            len: ALL,
            referring: 0,
        };
        let Some((k, spec, sym)) = reference_spec(i.encoding) else {
            return m;
        };
        let inst = i.at(place);
        let reference = match inst.operand(spec) {
            #[allow(clippy::cast_possible_wrap)] // Addresses' bits.
            Some(OperandKind::Label(t)) => {
                let page = sym.has(attr::PAGE);
                let base = if page { place & !0xFFF } else { place };
                let mut r = symbols
                    .number(place, t.wrapping_sub(base) as i64)
                    .unwrap_or_else(|| symbols.address(t));
                if page && r.part == Part::Whole {
                    r = r.part(Part::Page);
                }
                r
            }
            Some(OperandKind::Immediate(v)) => match symbols.number(place, v) {
                Some(r) => r,
                None => return m,
            },
            Some(OperandKind::Memory(mem)) => match symbols.number(place, mem.displacement) {
                Some(r) => r,
                None => return m,
            },
            _ => return m,
        };
        // Which operand it is: those of the specs before it that the word
        // has.
        let semantics = semantics(usize::from(i.encoding));
        let j = semantics
            .specs()
            .take(k)
            .filter(|s| inst.operand(s).is_some())
            .count();
        match zeroed(*i, spec, sym) {
            Some(word) => {
                m.instruction.bytes = word.to_le_bytes();
                m.reference = Some(reference);
                m.referring = (j as u8) | ((k as u8) << 4);
                m
            }
            // (Where 0 doesn't read as 0: the operands encoded again.)
            None => {
                let numbers = inst.machine_operands();
                let numbers = numbers.kinds();
                let toggled =
                    encode_operands(i.opcode(), numbers, place).map_or(0, |e| i.word() ^ e.word);
                let mut operands = [MachineOperand::Immediate(0); MAX_OPERANDS];
                for (o, kind) in operands.iter_mut().zip(numbers) {
                    *o = MachineOperand::of(kind);
                }
                if let Some(o) = operands.get_mut(j) {
                    *o = match *o {
                        MachineOperand::Address(_) => MachineOperand::Address(reference),
                        MachineOperand::Memory(mem) => {
                            MachineOperand::MemoryReference(mem, reference)
                        }
                        _ => MachineOperand::Reference(reference),
                    };
                }
                build(i.opcode(), &operands[..numbers.len()], toggled).unwrap_or(m)
            }
        }
    }

    fn encode<R: Resolver + ?Sized, F: FnMut(Fixup<Field>)>(
        &self,
        _: &(),
        m: &MachineInstruction,
        place: u64,
        resolver: &R,
        out: &mut [u8],
        mut fixups: F,
    ) -> Result<EncodedInstruction, EncodeError> {
        let bytes = out
            .get_mut(..4)
            .ok_or(EncodeError::Truncated { needed: 4 })?;
        let Some(reference) = m.reference else {
            bytes.copy_from_slice(&m.instruction.bytes);
            return Ok(m.instruction);
        };
        let index = m.instruction.encoding;
        let sym = number_symbol(index, m.referring >> 4).ok_or(EncodeError::InvalidOperands)?;
        let fixup = Fixup {
            offset: 0,
            field: field_of(sym, index),
            operand: m.referring & 0xF,
            reference,
        };
        // A PC-relative reference that resolves is encoded; an absolute
        // one is a fixup still (an image relocates it).
        let relative = matches!(sym.kind, Kind::Label);
        let mut encoded = m.instruction;
        let value = resolver.value(&reference);
        if let Some(value) = value {
            encoded = patch_word(&fixup, place, value, encoded, m.len)?;
        }
        bytes.copy_from_slice(&encoded.bytes);
        if !(relative && value.is_some()) {
            fixups(fixup);
        }
        Ok(encoded)
    }

    fn patch(
        &self,
        fixup: &Fixup<Field>,
        place: u64,
        value: i64,
        bytes: &mut [u8],
    ) -> Result<(), EncodeError> {
        let bytes = bytes
            .get_mut(..4)
            .ok_or(EncodeError::Truncated { needed: 4 })?;
        let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        // (Only an immediate patched by re-encoding needs the encoding.)
        let encoding = if fixup.field == Field::Immediate {
            crate::decode(word)
                .map_err(|_| EncodeError::InvalidOperands)?
                .encoding
        } else {
            0
        };
        let inst = EncodedInstruction {
            bytes: word.to_le_bytes(),
            encoding,
        };
        let patched = patch_word(fixup, place, value, inst, ALL)?;
        bytes.copy_from_slice(&patched.bytes);
        Ok(())
    }

    fn padding(&self, _: &(), out: &mut [u8]) -> Result<(), EncodeError> {
        if !out.len().is_multiple_of(4) {
            return Err(EncodeError::Unsupported);
        }
        for nop in out.as_chunks_mut::<4>().0 {
            *nop = NOP.to_le_bytes();
        }
        Ok(())
    }

    #[inline]
    fn lengths(&self, _: &(), _: &MachineInstruction) -> Lengths {
        Lengths::exactly(4)
    }
}

/// `nop`.
const NOP: u32 = 0xD503_201F;

/// A fixup's value written into its field of `inst` (an instruction of
/// `len` operands, as [`MachineInstruction`] counts them), as `encode` would
/// have.
#[allow(clippy::cast_possible_wrap)] // Addresses' bits.
fn patch_word(
    fixup: &Fixup<Field>,
    place: u64,
    value: i64,
    inst: EncodedInstruction,
    len: u8,
) -> Result<EncodedInstruction, EncodeError> {
    let operand = fixup.operand;
    let out = EncodeError::OutOfRange { operand };
    let mut word = inst.word();
    // A signed offset in `width` bits.
    let fits = |n: i64, width: u32| {
        let half = 1i64 << (width - 1);
        (-half..half).contains(&n)
    };
    let put_bits = |word: &mut u32, low: u32, width: u32, n: i64| {
        let m = if width >= 32 {
            u32::MAX
        } else {
            (1u32 << width) - 1
        };
        *word = (*word & !(m << low)) | (((n as u32) & m) << low);
    };
    let relative = |word: &mut u32, low: u32, width: u32| {
        let offset = value.wrapping_sub(place as i64);
        if offset & 3 != 0 {
            return Err(EncodeError::Misaligned { operand });
        }
        if !fits(offset >> 2, width) {
            return Err(out);
        }
        put_bits(word, low, width, offset >> 2);
        Ok(())
    };
    let adr = |word: &mut u32, offset: i64| {
        if !fits(offset, 21) {
            return Err(out);
        }
        put_bits(word, 29, 2, offset & 3);
        put_bits(word, 5, 19, offset >> 2);
        Ok(())
    };
    match fixup.field {
        Field::Branch26 => relative(&mut word, 0, 26)?,
        Field::Branch19 => relative(&mut word, 5, 19)?,
        Field::Branch14 => relative(&mut word, 5, 14)?,
        Field::Relative { low, width } => {
            if width == 0 || u32::from(low) + u32::from(width) > 32 {
                return Err(EncodeError::InvalidOperands);
            }
            relative(&mut word, u32::from(low), u32::from(width))?;
        }
        Field::Adr21 => adr(&mut word, value.wrapping_sub(place as i64))?,
        Field::Page21 => adr(
            &mut word,
            ((value as u64 & !0xFFF).wrapping_sub(place & !0xFFF) as i64) >> 12,
        )?,
        Field::Low12 { scale } => {
            let low = part_of(fixup.reference.part, value, operand)?;
            let unit = 1i64.checked_shl(u32::from(scale)).ok_or(out)?;
            if low % unit != 0 {
                return Err(EncodeError::Misaligned { operand });
            }
            let n = low / unit;
            if !(0..4096).contains(&n) {
                return Err(out);
            }
            put_bits(&mut word, 10, 12, n);
        }
        Field::MoveWide => {
            let n = part_of(fixup.reference.part, value, operand)?;
            if !(0..=0xFFFF).contains(&n) {
                return Err(out);
            }
            put_bits(&mut word, 5, 16, n);
        }
        Field::Immediate => return repatch(inst, len, place, fixup, value),
    }
    Ok(EncodedInstruction {
        bytes: word.to_le_bytes(),
        encoding: inst.encoding,
    })
}

/// A fixup of another immediate: the word (as `encode` wrote it, the
/// reference's field 0) re-encoded with the value.
fn repatch(
    inst: EncodedInstruction,
    len: u8,
    place: u64,
    fixup: &Fixup<Field>,
    value: i64,
) -> Result<EncodedInstruction, EncodeError> {
    let operand = fixup.operand;
    let word = inst.word();
    let ops = inst.at(place).machine_operands();
    let mut numbers = ops.kinds;
    let n = if len == ALL {
        ops.len
    } else {
        usize::from(len).min(ops.len)
    };
    let numbers = &mut numbers[..n];
    let opcode = inst.opcode();
    let canonical = encode_operands(opcode, numbers, place)?;
    let toggled = word ^ canonical.word;
    match numbers.get_mut(usize::from(operand)) {
        Some(OperandKind::Immediate(v)) => *v = part_of(fixup.reference.part, value, operand)?,
        Some(OperandKind::Memory(m)) => {
            m.displacement = part_of(fixup.reference.part, value, operand)?;
        }
        // (An address.)
        #[allow(clippy::cast_sign_loss)] // An address's bits.
        Some(OperandKind::Label(t)) => *t = value as u64,
        _ => return Err(EncodeError::InvalidOperands),
    }
    let e = encode_operands(opcode, numbers, place)?;
    Ok(match verify(opcode, e.word ^ toggled, place, numbers) {
        Some((exact, index)) if toggled != 0 && exact == e.exact => EncodedInstruction {
            bytes: (e.word ^ toggled).to_le_bytes(),
            encoding: index,
        },
        _ => EncodedInstruction {
            bytes: e.word.to_le_bytes(),
            encoding: e.index,
        },
    })
}

/// For tools: why `word` doesn't round-trip, if it doesn't (`None`: it
/// isn't an instruction, or it does).
#[doc(hidden)]
pub fn explain_encoding(word: u32) -> Option<alloc::string::String> {
    use core::fmt::Write as _;
    let i = crate::decode(word).ok()?;
    let ops = i.at(0x1000).machine_operands();
    let numbers = ops.kinds();
    let mut out = alloc::string::String::new();
    let _ = writeln!(out, "{word:08x} {} {:?}", i.opcode().name(), numbers);
    for k in encoding_range(i.opcode()) {
        let r = encode_part(i.opcode(), k, numbers, 0x1000);
        let _ = writeln!(
            out,
            "  part {k} ({:08x}/{:08x}): {:?}",
            encoding(k).mask,
            encoding(k).value,
            r.map(|e| (e.word, e.exact))
        );
    }
    Some(out)
}
