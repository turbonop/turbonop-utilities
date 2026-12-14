//! An instruction's operands, typed: registers (with their width, and
//! for vectors their arrangement and lane), lists of them, immediates,
//! labels, conditions, shifts and extends, memory addresses (with their
//! indexing and writeback), and SME's ZA slices.
//!
//! The operands are the template's (what the formatter shows, in its
//! order; an alias's, for an alias), each classified when the tables are
//! built (tools/isa-gen's `operand_specs`) and evaluated here from the word.
//! Each says how the instruction uses it ([`Access`], from LLVM's
//! records); [`EncodedInstruction::written_registers`] has the complete write
//! set, implicit registers included.

use crate::access::{Element, Register};
use crate::format::{Special, bitmask, fp_imm8, is_fp_imm8, number, raw, raw_value, special_value};
use crate::tables::{
    Kind, NONE, OpSpec, Prefix, REG_CLASSES, Symbol, TEXT_AL, TEXT_LSL, TEXT_UXTW, TEXT_UXTX, Text,
    attr, file, opk, pair_second, role, symbol, text, text_flag, value,
};
use crate::{EncodedInstruction, Inst, Name};

pub use turbonop_isa::Access;

/// An access from the access data's bits (1 read, 2 written).
fn access_of_bits(b: u8) -> Access {
    match b & 3 {
        1 => Access::READ,
        2 => Access::WRITE,
        3 => Access::READ_WRITE,
        _ => Access::NONE,
    }
}

/// A vector's arrangement (`16B`: 16 lanes of bytes), or an element size
/// alone (`D` of an SVE register, or of an indexed lane): `lanes` 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Arrangement {
    /// The number of lanes (0 for an SVE vector or a lone element).
    pub lanes: u8,
    /// The lanes' size.
    pub element: Element,
}

impl Arrangement {
    /// The arrangement's size in bits, if it has lanes (64 or 128).
    pub fn bits(self) -> Option<u32> {
        (self.lanes != 0).then(|| u32::from(self.lanes) * self.element.bits())
    }
}

/// SVE predication: merging (`/M`) or zeroing (`/Z`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Predication {
    /// No qualifier.
    None,
    /// `/M`: inactive elements keep their values.
    Merging,
    /// `/Z`: inactive elements are set to zero.
    Zeroing,
}

/// A register operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RegisterOperand {
    /// The register, with its width.
    pub register: Register,
    /// A vector's arrangement, or an SVE register's or tile's element
    /// size.
    pub arrangement: Option<Arrangement>,
    /// A lane (`v0.s[1]`), or SME2's ZT0 offset.
    pub lane: Option<u8>,
    /// A predicate's qualifier (`p0/m`).
    pub predication: Predication,
    /// PSEL's predicate select: a register and an immediate
    /// (`p0.s[w12, 1]`).
    pub select: Option<(Register, u8)>,
    /// Written back in place (MOPS's `x2!`).
    pub writeback: bool,
}

/// A list of registers (`{ v0.16b, v1.16b }`, `{ z0.d-z3.d }`,
/// `{ z0.s, z8.s }`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RegisterList {
    /// The first register.
    pub first: Register,
    /// How many.
    pub count: u8,
    /// How far apart (1: consecutive, modulo 32 for V and Z, 16 for P).
    pub stride: u8,
    /// Their arrangement or element size.
    pub arrangement: Option<Arrangement>,
    /// A lane, for structure loads and stores of one lane.
    pub lane: Option<u8>,
}

impl RegisterList {
    /// The list's registers, in order.
    pub fn iter(&self) -> impl Iterator<Item = Register> {
        let (first, stride) = (*self, self.stride);
        (0..self.count).map(move |i| first.nth(u32::from(i) * u32::from(stride)))
    }

    fn nth(&self, k: u32) -> Register {
        let wrap = |n: u8, m: u32| ((u32::from(n) + k) % m) as u8;
        match self.first {
            Register::V(n) => Register::V(wrap(n, 32)),
            Register::Q(n) => Register::Q(wrap(n, 32)),
            Register::D(n) => Register::D(wrap(n, 32)),
            Register::Z(n) => Register::Z(wrap(n, 32)),
            Register::P(n) => Register::P(wrap(n, 16)),
            Register::Pn(n) => Register::Pn(wrap(n, 16)),
            Register::X(n) if u32::from(n) + k >= 31 => Register::Xzr,
            Register::X(n) => Register::X((u32::from(n) + k) as u8),
            Register::W(n) if u32::from(n) + k >= 31 => Register::Wzr,
            Register::W(n) => Register::W((u32::from(n) + k) as u8),
            r => r,
        }
    }
}

/// A shift or extend: of a register operand, a memory operand's index,
/// or an immediate (`#1, lsl #12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShiftKind {
    /// Logical shift left.
    Lsl,
    /// Logical shift right.
    Lsr,
    /// Arithmetic shift right.
    Asr,
    /// Rotate right.
    Ror,
    /// Masking shift left (shifting in ones: MOVI).
    Msl,
    /// Zero-extend a byte.
    Uxtb,
    /// Zero-extend a halfword.
    Uxth,
    /// Zero-extend a word.
    Uxtw,
    /// Zero-extend a doubleword (no change).
    Uxtx,
    /// Sign-extend a byte.
    Sxtb,
    /// Sign-extend a halfword.
    Sxth,
    /// Sign-extend a word.
    Sxtw,
    /// Sign-extend a doubleword (no change).
    Sxtx,
}

impl ShiftKind {
    /// Whether it is an extend (UXTB to SXTX) rather than a shift.
    pub fn is_extend(self) -> bool {
        !matches!(
            self,
            ShiftKind::Lsl | ShiftKind::Lsr | ShiftKind::Asr | ShiftKind::Ror | ShiftKind::Msl
        )
    }
}

/// A condition code (as the operand shows it: CSET's is the inverse of
/// the encoded one).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[allow(missing_docs, reason = "the architecture's names")]
pub enum Condition {
    Eq,
    Ne,
    Hs,
    Lo,
    Mi,
    Pl,
    Vs,
    Vc,
    Hi,
    Ls,
    Ge,
    Lt,
    Gt,
    Le,
    Al,
    Nv,
}

impl Condition {
    /// The condition by its encoding (0 EQ to 15 NV).
    pub fn from_bits(b: u8) -> Condition {
        const ALL: [Condition; 16] = [
            Condition::Eq,
            Condition::Ne,
            Condition::Hs,
            Condition::Lo,
            Condition::Mi,
            Condition::Pl,
            Condition::Vs,
            Condition::Vc,
            Condition::Hi,
            Condition::Ls,
            Condition::Ge,
            Condition::Lt,
            Condition::Gt,
            Condition::Le,
            Condition::Al,
            Condition::Nv,
        ];
        ALL[usize::from(b & 15)]
    }

    /// Its encoding (0 EQ to 15 NV).
    pub fn bits(self) -> u8 {
        self as u8
    }
}

/// How a memory operand's base is updated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AddressingMode {
    /// `[base, offset]`: not updated.
    Offset,
    /// `[base, offset]!`: the address is base + offset, written back to
    /// the base first.
    PreIndex,
    /// `[base], offset`: the address is the base, which is then advanced
    /// by the offset (or the index register).
    PostIndex,
}

/// A memory operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MemoryOperand {
    /// The base: X*n* or SP, or an SVE vector of addresses (`[z0.d, #8]`).
    pub base: Register,
    /// The base vector's element size (SVE).
    pub base_arrangement: Option<Arrangement>,
    /// An index register (`[x0, x1, lsl #3]`, `[x0, z1.d]`), or a
    /// post-index register (`[x0], x1`).
    pub index: Option<Register>,
    /// The index's shift or extend, and its amount.
    pub index_shift: Option<(ShiftKind, u8)>,
    /// The immediate offset, in bytes (or in vector lengths, with
    /// `vector_length_units`).
    pub displacement: i64,
    /// Whether the offset is in multiples of the vector (or predicate)
    /// length: `[x0, #1, mul vl]`.
    pub vector_length_units: bool,
    /// Pre- or post-indexing (the base is written back), or neither.
    pub mode: AddressingMode,
}

/// An SME ZA operand that selects part of ZA: an array vector group
/// (`za.s[w8, 0, vgx2]`) or a tile slice (`za1h.s[w12, 3]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ZaSlice {
    /// The tile, for tile slices.
    pub tile: Option<u8>,
    /// The element size.
    pub element: Option<Element>,
    /// For tile slices: vertical (`V`) or horizontal (`H`).
    pub vertical: Option<bool>,
    /// The slice index register (W8-W11 or W12-W15).
    pub index: Register,
    /// The offset added to it.
    pub offset: u16,
    /// For a range of offsets (`0:1`), the last.
    pub last: Option<u16>,
    /// The vector group size (`vgx2`, `vgx4`), or 0.
    pub vgx: u8,
}

/// A system register by its encoding (MRS and MSR).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[allow(missing_docs, reason = "the architecture's names")]
pub struct SystemRegister {
    pub op0: u8,
    pub op1: u8,
    pub crn: u8,
    pub crm: u8,
    pub op2: u8,
}

/// What an operand is.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum OperandKind {
    /// A register.
    Register(RegisterOperand),
    /// A list of registers.
    List(RegisterList),
    /// An integer immediate (logical immediates decoded to their value;
    /// shifts' amounts are [`OperandKind::Shift`]).
    Immediate(i64),
    /// A floating-point immediate.
    FloatImmediate(f64),
    /// A PC-relative target address.
    Label(u64),
    /// A condition.
    Condition(Condition),
    /// A shift or extend of the operand before it.
    Shift(ShiftKind, u8),
    /// SVE's `mul #<imm>`: a multiplier.
    Multiplier(u8),
    /// A memory address.
    Memory(MemoryOperand),
    /// A part of ZA.
    Za(ZaSlice),
    /// ZERO's tiles: a mask of the 64-bit tiles ZA0.D to ZA7.D.
    ZaTiles(u8),
    /// A system register (MRS, MSR).
    SystemRegister(SystemRegister),
    /// A named option: a prefetch operation (`PLDL1KEEP`), barrier
    /// option (`SY`), SVE pattern (`POW2`), system operation (`IVAC`),
    /// PSTATE field, hint argument (`CSYNC`), ... (each a constant in
    /// [`names`](crate::names)).
    Name(Name),
}

/// A machine instruction's operands, as numbers, and their specs (see
/// [`Inst::machine_operands`]).
pub(crate) struct OperandNumbers {
    pub kinds: [OperandKind; MAX_OPERANDS],
    pub specs: [u8; MAX_OPERANDS],
    pub len: usize,
}

impl OperandNumbers {
    /// The operands.
    #[inline]
    pub fn kinds(&self) -> &[OperandKind] {
        &self.kinds[..self.len]
    }
}

/// An operand, and how the instruction uses it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Operand {
    /// What it is.
    pub kind: OperandKind,
    /// Whether the instruction reads or writes it (registers), loads or
    /// stores it (memory); `None` for immediates and the like. A
    /// memory operand's registers are read, and with pre- or
    /// post-indexing its base is written too (as written_registers says).
    pub access: Access,
}

/// The most operands an instruction has.
pub const MAX_OPERANDS: usize = 8;

/// An instruction's operands: a fixed-size array (no allocation).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Operands {
    ops: [Operand; MAX_OPERANDS],
    len: u8,
}

impl core::ops::Deref for Operands {
    type Target = [Operand];
    fn deref(&self) -> &[Operand] {
        &self.ops[..usize::from(self.len)]
    }
}

impl<'a> IntoIterator for &'a Operands {
    type Item = &'a Operand;
    type IntoIter = core::slice::Iter<'a, Operand>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// A symbol's value: a number, a floating-point number, or a table's
/// text.
#[derive(Clone, Copy)]
pub(crate) enum Val {
    Num(i64),
    Fp(f64),
    Text(&'static Text),
}

/// What format.rs's `render_symbol` shows for `sym`, as a value (`None`
/// where it shows nothing, or can't).
pub(crate) fn sym_value(inst: &Inst, sym: &Symbol) -> Option<Val> {
    let w = inst.word;
    if let Some((p, v)) = sym.when()
        && value(p, w) != v
    {
        return None;
    }
    if let Some(t) = sym.table() {
        let key = value(t.key, w);
        let Some(&(_, _, _, expr, mul, add, _, result)) = t.rows.iter().find(|r| key & r.0 == r.1)
        else {
            if sym.has(attr::CONDITION) {
                return text(TEXT_AL).map(Val::Text);
            }
            return sym.has(attr::ORIMM).then(|| Val::Num(raw(sym, w) as i64));
        };
        if !expr.is_empty() {
            return Some(Val::Num(mul * value(expr, w) as i64 + add));
        }
        let result = text(result)?;
        if result.flags & text_flag::ABSENT != 0 {
            return None;
        }
        // (An operation with no name: its number.)
        if result.flags & text_flag::UNNAMED != 0 {
            return Some(Val::Num(raw(sym, w) as i64));
        }
        // (A condition's "CS|HS": either name.)
        if sym.has(attr::CONDITION) {
            return Some(Val::Text(result));
        }
        // An extended register's UXTW (32-bit) or UXTX (64-bit) is LSL only
        // where Rd or Rn is SP (LLVM's printArithExtend; as format.rs's
        // render_symbol shows it).
        if sym.has(attr::LSLSP)
            && matches!(
                result.shift,
                Some((ShiftKind::Lsl | ShiftKind::Uxtw | ShiftKind::Uxtx, _))
            )
        {
            let wide = w >> 31 == 1;
            if (w >> 13) & 7 == if wide { 3 } else { 2 } {
                let sets_flags = (w >> 29) & 1 == 1;
                let sp = (w & 0x1F == 31 && !sets_flags) || (w >> 5) & 0x1F == 31;
                let t = match (sp, wide) {
                    (true, _) => TEXT_LSL,
                    (false, true) => TEXT_UXTX,
                    (false, false) => TEXT_UXTW,
                };
                return text(t).map(Val::Text);
            }
        }
        // An extended register's UXTW or UXTX is LSL where Rd or Rn is
        // SP (as format.rs's render_symbol says).
        if let Some((lsl, other)) = result.alternatives {
            let sets_flags = (w >> 29) & 1 == 1;
            let sp = (w >> 5) & 0x1F == 31 || (w & 0x1F == 31 && !sets_flags);
            return text(if sp { lsl } else { other }).map(Val::Text);
        }
        return Some(Val::Text(result));
    }
    if sym.has(attr::MAY_SPECIAL)
        && let Some(s) = special_value(inst, sym)
    {
        return match s {
            Special::Num(v, _) | Special::Hash(v) | Special::Decimal(v) => Some(Val::Num(v)),
            Special::Text(t) | Special::Lower(t) => Some(if t.flags & text_flag::INTEGER != 0 {
                Val::Num(t.number.unwrap_or(0))
            } else {
                Val::Text(t)
            }),
            Special::ZaMask(m) => Some(Val::Num(m as i64)),
            Special::Absent => None,
        };
    }
    if is_fp_imm8(sym) {
        return Some(Val::Fp(fp_imm8(raw_value(sym, w))));
    }
    if let Kind::FloatPair(p) = sym.kind {
        return Some(Val::Fp(p.value(raw(sym, w))));
    }
    Some(Val::Num(match sym.kind {
        Kind::Pair(_) => pair_second(raw(sym, w)) as i64,
        Kind::Label => {
            let n = number(sym, w) as u64;
            let base = if sym.has(attr::PAGE) {
                inst.address & !0xFFF
            } else {
                inst.address
            };
            base.wrapping_add(n) as i64
        }
        Kind::Bitmask => bitmask(inst)?,
        Kind::Pn if sym.has(attr::PN8) && number(sym, w) < 8 => number(sym, w) + 8,
        _ => number(sym, w),
    }))
}

/// A part's value: its symbol's, or its literal's.
pub(crate) fn part_value(inst: &Inst, sym: u16, lit: u16) -> Option<Val> {
    if sym == NONE {
        let t = text(lit)?;
        if let Some(n) = t.number {
            return Some(Val::Num(n));
        }
        return Some(t.float.map_or(Val::Text(t), Val::Fp));
    }
    sym_value(inst, symbol(usize::from(sym)))
}

pub(crate) fn part_num(inst: &Inst, sym: u16, lit: u16) -> Option<i64> {
    match part_value(inst, sym, lit)? {
        Val::Num(n) => Some(n),
        Val::Text(t) => t.number,
        Val::Fp(_) => None,
    }
}

pub(crate) fn part_text(inst: &Inst, sym: u16, lit: u16) -> Option<&'static Text> {
    match part_value(inst, sym, lit)? {
        Val::Text(t) => Some(t),
        _ => None,
    }
}

/// A part's text: its literal (whatever it is), or its symbol's text.
pub(crate) fn part_or_literal(inst: &Inst, sym: u16, lit: u16) -> Option<&'static Text> {
    if sym == NONE {
        text(lit)
    } else {
        part_text(inst, sym, lit)
    }
}

/// The register a symbol names (with `prefix`: `<V>`'s or `<R>`'s
/// letter, or a template's literal one).
pub(crate) fn register(inst: &Inst, sym: u16, lit: u16, prefix: Option<u8>) -> Option<Register> {
    if sym == NONE {
        return text(lit)?.register;
    }
    let s = symbol(usize::from(sym));
    let Val::Num(n) = sym_value(inst, s)? else {
        return None;
    };
    // A register of one of LLVM's classes is as its decoder has it (Z0-Z14
    // even, encoded as half; PN8-PN15; W12-W15; ...): the field's value
    // through the class, where the symbol is the field.
    let class = (s.class != 255).then(|| &REG_CLASSES[usize::from(s.class)]);
    let n = match class {
        Some(c) if c.count == 1 && !matches!(s.kind, Kind::Pair(_)) => c
            .firsts
            .get(raw(s, inst.word) as usize)
            .filter(|&&f| f != 255)
            .map_or(n, |&f| i64::from(f)),
        _ => n,
    };
    let n8 = (n & 0xFF) as u8;
    let gpr = |wide: bool, sp: bool| match (n8, wide, sp) {
        (31, true, true) => Register::Sp,
        (31, false, true) => Register::Wsp,
        (31, true, false) => Register::Xzr,
        (31, false, false) => Register::Wzr,
        (_, true, _) => Register::X(n8),
        (_, false, _) => Register::W(n8),
    };
    // A prefix says the file.
    if let Some(p) = prefix {
        return Some(match p {
            b'W' => gpr(false, false),
            b'X' => gpr(true, false),
            b'B' => Register::B(n8),
            b'H' => Register::H(n8),
            b'S' => Register::S(n8),
            b'D' => Register::D(n8),
            b'Q' => Register::Q(n8),
            b'V' => Register::V(n8),
            b'Z' => Register::Z(n8),
            b'P' => Register::P(n8),
            _ => return None,
        });
    }
    let by_prefix = |p: Prefix| {
        Some(match p {
            Prefix::V => Register::V(n8),
            Prefix::B => Register::B(n8),
            Prefix::H => Register::H(n8),
            Prefix::S => Register::S(n8),
            Prefix::D => Register::D(n8),
            Prefix::Q => Register::Q(n8),
            Prefix::Z => Register::Z(n8),
            Prefix::P => Register::P(n8),
            Prefix::Za => Register::ZaTile(Element::B, n8),
            Prefix::None | Prefix::C => return None,
        })
    };
    // The template's kind says the width (`sxtb x0, w1`'s source is W1,
    // whatever LLVM's class); the class, the file otherwise.
    match s.kind {
        Kind::Gpr(wide) | Kind::Pair(wide) => return Some(gpr(wide, false)),
        Kind::GprSp(wide) => return Some(gpr(wide, true)),
        Kind::Pn => return Some(Register::Pn(n8)),
        Kind::Reg(p) if !matches!(p, Prefix::Za | Prefix::None | Prefix::C) => {
            return by_prefix(p);
        }
        _ => {}
    }
    if let Some(c) = class {
        return Some(match c.file {
            file::X => gpr(true, false),
            file::XSP => gpr(true, true),
            file::W => gpr(false, false),
            file::WSP => gpr(false, true),
            4 => Register::B(n8),
            5 => Register::H(n8),
            6 => Register::S(n8),
            7 => Register::D(n8),
            8 => Register::Q(n8),
            9 | 10 => Register::V(n8),
            file::Z => Register::Z(n8),
            file::P => Register::P(n8),
            file::PN => Register::Pn(n8),
            file::ZA => match Element::from_code(c.element) {
                Some(e) => Register::ZaTile(e, n8),
                None => Register::Za,
            },
            _ => Register::Zt0,
        });
    }
    match s.kind {
        Kind::Gpr(wide) | Kind::Pair(wide) => Some(gpr(wide, false)),
        Kind::GprSp(wide) => Some(gpr(wide, true)),
        Kind::Pn => Some(Register::Pn(n8)),
        Kind::Reg(p) => by_prefix(p),
        _ => None,
    }
}

/// A register's prefix letter: `<V>`'s or `<R>`'s value, or a literal.
pub(crate) fn prefix_letter(inst: &Inst, sym: u16, lit: u16) -> Option<u8> {
    let t = part_or_literal(inst, sym, lit)?;
    (t.letter != 0).then_some(t.letter)
}

/// The arrangement a part gives.
pub(crate) fn arrangement(inst: &Inst, sym: u16, lit: u16) -> Option<Arrangement> {
    part_or_literal(inst, sym, lit)?.arrangement
}

/// A shift or extend from its name part and amount part.
pub(crate) fn shift(inst: &Inst, sym: u16, lit: u16) -> Option<(ShiftKind, u8)> {
    part_or_literal(inst, sym, lit)?.shift
}

impl EncodedInstruction {
    /// The instruction's operands (at `address`: a label's target is from
    /// it), in the order the formatter shows them (an alias's, for an
    /// alias), with the condition Microsoft folds into the mnemonic
    /// (`b.eq`, `cseleq`) last. Operands the word leaves out (an optional
    /// shift that has no value) are left out.
    pub fn detailed_operands(&self, address: u64) -> Operands {
        self.at(address).operands()
    }

    /// For tests: how many operands the template has (some may be left
    /// out of [`EncodedInstruction::operands`], where the word has no value for
    /// them).
    #[doc(hidden)]
    pub fn template_operand_count(&self) -> usize {
        crate::tables::semantics(usize::from(self.encoding))
            .operands
            .len()
    }
}

impl Inst {
    /// The address its label operand names (a branch's target, `adr`'s
    /// address, a literal's): that operand alone, not all of them.
    pub(crate) fn label(&self) -> Option<u64> {
        for spec in crate::tables::semantics(usize::from(self.encoding)).operands {
            if spec.kind != opk::IMM {
                continue;
            }
            let Some(&(_, s, l)) = spec.parts.iter().find(|p| p.0 == role::VALUE) else {
                continue;
            };
            if s != NONE && matches!(symbol(usize::from(s)).kind, Kind::Label) {
                return part_num(self, s, l).map(|n| n as u64);
            }
        }
        None
    }

    /// Its memory operands alone (not evaluating the others).
    pub(crate) fn memory_operands(&self) -> impl Iterator<Item = Operand> + use<> {
        let mut out = [None; 2];
        let mut n = 0;
        for spec in crate::tables::semantics(usize::from(self.encoding)).operands {
            if spec.kind != opk::MEM || n == out.len() {
                continue;
            }
            if let Some(kind) = self.operand(spec) {
                out[n] = Some(Operand {
                    kind,
                    access: access_of_bits(spec.access),
                });
                n += 1;
            }
        }
        out.into_iter().flatten()
    }

    pub(crate) fn operands(&self) -> Operands {
        self.operands_and_specs().0
    }

    /// Its operands, and the index of each one's [`OpSpec`] (those the
    /// word leaves out have none).
    pub(crate) fn operands_and_specs(&self) -> (Operands, [u8; MAX_OPERANDS]) {
        let blank = Operand {
            kind: OperandKind::Immediate(0),
            access: Access::NONE,
        };
        let mut out = Operands {
            ops: [blank; MAX_OPERANDS],
            len: 0,
        };
        let mut specs = [0u8; MAX_OPERANDS];
        for (k, spec) in crate::tables::semantics(usize::from(self.encoding))
            .operands
            .iter()
            .enumerate()
        {
            if usize::from(out.len) == MAX_OPERANDS {
                break;
            }
            if let Some(kind) = self.operand(spec) {
                out.ops[usize::from(out.len)] = Operand {
                    kind,
                    access: access_of_bits(spec.access),
                };
                specs[usize::from(out.len)] = k as u8;
                out.len += 1;
            }
        }
        (out, specs)
    }

    /// What its machine instruction's operands are, as numbers: its
    /// operands, then its mnemonic's (`B.<cond>`'s condition); each with
    /// its spec's index (in [`Semantics::specs`](crate::tables::Semantics::specs)).
    pub(crate) fn machine_operands(&self) -> OperandNumbers {
        let mut out = OperandNumbers {
            kinds: [OperandKind::Immediate(0); MAX_OPERANDS],
            specs: [0; MAX_OPERANDS],
            len: 0,
        };
        for (k, spec) in crate::tables::semantics(usize::from(self.encoding))
            .specs()
            .enumerate()
        {
            if out.len == MAX_OPERANDS {
                break;
            }
            if let Some(kind) = self.operand(spec) {
                out.kinds[out.len] = kind;
                out.specs[out.len] = k as u8;
                out.len += 1;
            }
        }
        out
    }

    pub(crate) fn operand(&self, spec: &OpSpec) -> Option<OperandKind> {
        let parts = spec.parts;
        let find = |r: u8| parts.iter().find(|p| p.0 == r).map(|&(_, s, l)| (s, l));
        Some(match spec.kind {
            opk::REG => {
                let prefix = find(role::PREFIX).and_then(|(s, l)| prefix_letter(self, s, l));
                let (s, l) = find(role::REG)?;
                let reg = register(self, s, l, prefix)?;
                let arrangement = find(role::ARR).and_then(|(s, l)| arrangement(self, s, l));
                OperandKind::Register(RegisterOperand {
                    register: match (reg, arrangement) {
                        (Register::ZaTile(_, n), Some(a)) => Register::ZaTile(a.element, n),
                        (r, _) => r,
                    },
                    arrangement,
                    lane: find(role::LANE)
                        .and_then(|(s, l)| part_num(self, s, l))
                        .map(|n| n as u8),
                    predication: find(role::PRED)
                        .and_then(|(s, l)| part_or_literal(self, s, l))
                        .map_or(Predication::None, |t| t.predication),
                    select: match (find(role::ZAINDEX), find(role::ZAOFF)) {
                        (Some((s, l)), Some((os, ol))) => {
                            Some((register(self, s, l, None)?, part_num(self, os, ol)? as u8))
                        }
                        _ => None,
                    },
                    writeback: find(role::WB).is_some(),
                })
            }
            opk::LIST => {
                let regs = parts
                    .iter()
                    .filter(|p| p.0 == role::REG || p.0 == role::RANGE);
                let mut first = None;
                let mut second = None;
                let mut count = 0u8;
                let mut range_end = None;
                for &(r, s, l) in regs {
                    let reg = register(self, s, l, None)?;
                    if r == role::RANGE {
                        range_end = Some(reg);
                        continue;
                    }
                    count += 1;
                    if first.is_none() {
                        first = Some(reg);
                    } else if second.is_none() {
                        second = Some(reg);
                    }
                }
                let first = first?;
                let num = |r: Register| match r {
                    Register::V(n)
                    | Register::Q(n)
                    | Register::D(n)
                    | Register::Z(n)
                    | Register::X(n)
                    | Register::W(n) => Some((n, 32u8)),
                    Register::P(n) | Register::Pn(n) => Some((n, 16)),
                    Register::Xzr | Register::Wzr => Some((31, 32)),
                    _ => None,
                };
                let (f, m) = num(first)?;
                let (count, stride) = match (range_end, second) {
                    (Some(last), _) => {
                        let (l, _) = num(last)?;
                        ((l + m - f) % m + 1, 1)
                    }
                    (None, Some(s)) => (count, (num(s)?.0 + m - f) % m),
                    (None, None) => (1, 1),
                };
                OperandKind::List(RegisterList {
                    first,
                    count,
                    stride,
                    arrangement: find(role::ARR).and_then(|(s, l)| arrangement(self, s, l)),
                    lane: find(role::LANE)
                        .and_then(|(s, l)| part_num(self, s, l))
                        .map(|n| n as u8),
                })
            }
            opk::IMM | opk::FPIMM => {
                let (s, l) = find(role::VALUE)?;
                if s != NONE {
                    let sym = symbol(usize::from(s));
                    if sym.has(attr::CONDITION) {
                        return Some(OperandKind::Condition(part_text(self, s, l)?.condition?));
                    }
                    if matches!(sym.kind, Kind::Label) {
                        return Some(OperandKind::Label(part_num(self, s, l)? as u64));
                    }
                }
                match part_value(self, s, l)? {
                    Val::Num(n) => OperandKind::Immediate(n),
                    Val::Fp(f) => OperandKind::FloatImmediate(f),
                    Val::Text(t) => {
                        if let Some(n) = t.number {
                            OperandKind::Immediate(n)
                        } else if let Some(f) = t.hash_float {
                            OperandKind::FloatImmediate(f)
                        } else {
                            OperandKind::Name(Name::of(t)?)
                        }
                    }
                }
            }
            opk::COND => {
                let (s, l) = find(role::VALUE)?;
                OperandKind::Condition(part_text(self, s, l)?.condition?)
            }
            opk::SHIFT => {
                let (s, l) = find(role::SHIFT)?;
                let (kind, mut amount) = shift(self, s, l)?;
                if let Some((s, l)) = find(role::AMOUNT) {
                    amount = part_num(self, s, l).unwrap_or(0) as u8;
                }
                OperandKind::Shift(kind, amount)
            }
            opk::MUL => {
                let (s, l) = find(role::VALUE)?;
                OperandKind::Multiplier(part_num(self, s, l)? as u8)
            }
            opk::MEM => {
                let (s, l) = find(role::REG)?;
                let base = register(self, s, l, None)?;
                let mut m = MemoryOperand {
                    base,
                    base_arrangement: None,
                    index: None,
                    index_shift: None,
                    displacement: 0,
                    vector_length_units: false,
                    mode: AddressingMode::Offset,
                };
                let mut last = role::REG;
                for &(r, s, l) in parts {
                    match r {
                        role::ARR if last == role::REG => {
                            m.base_arrangement = arrangement(self, s, l);
                        }
                        role::INDEX => m.index = register(self, s, l, None),
                        role::OFFSET => m.displacement = part_num(self, s, l).unwrap_or(0),
                        role::SHIFT => m.index_shift = shift(self, s, l),
                        role::AMOUNT => {
                            if let Some((k, _)) = m.index_shift {
                                m.index_shift = Some((k, part_num(self, s, l).unwrap_or(0) as u8));
                            }
                        }
                        role::MULVL => m.vector_length_units = true,
                        role::WB => m.mode = AddressingMode::PreIndex,
                        role::POST => m.mode = AddressingMode::PostIndex,
                        _ => {}
                    }
                    if r != role::ARR {
                        last = r;
                    }
                }
                // (A post-index register XZR is the immediate form's: no
                // index.)
                if m.index == Some(Register::Xzr) && m.mode == AddressingMode::PostIndex {
                    m.index = None;
                }
                OperandKind::Memory(m)
            }
            opk::ZA => {
                let tile = find(role::TILE).and_then(|(s, l)| {
                    if s == NONE {
                        text(l)?.small
                    } else {
                        part_num(self, s, l).map(|n| n as u8)
                    }
                });
                let element = find(role::ARR)
                    .and_then(|(s, l)| arrangement(self, s, l))
                    .map(|a| a.element);
                let Some((is, il)) = find(role::ZAINDEX) else {
                    // A whole tile, or ZA.
                    return Some(OperandKind::Register(RegisterOperand {
                        register: match (tile, element) {
                            (Some(t), Some(e)) => Register::ZaTile(e, t),
                            _ => Register::Za,
                        },
                        arrangement: element.map(|e| Arrangement {
                            lanes: 0,
                            element: e,
                        }),
                        lane: None,
                        predication: Predication::None,
                        select: None,
                        writeback: false,
                    }));
                };
                OperandKind::Za(ZaSlice {
                    tile,
                    element,
                    vertical: find(role::HV)
                        .and_then(|(s, l)| part_text(self, s, l))
                        .map(|t| t.flags & text_flag::VERTICAL != 0),
                    index: register(self, is, il, None)?,
                    offset: find(role::ZAOFF)
                        .and_then(|(s, l)| part_num(self, s, l))
                        .unwrap_or(0) as u16,
                    last: find(role::ZALAST)
                        .and_then(|(s, l)| part_num(self, s, l))
                        .map(|n| n as u16),
                    vgx: find(role::VGX)
                        .and_then(|(_, l)| text(l))
                        .map_or(0, |t| t.vgx),
                })
            }
            opk::SYSREG => {
                let mut v = [0u8; 5];
                for (i, &(_, s, l)) in parts.iter().take(5).enumerate() {
                    v[i] = part_num(self, s, l)? as u8;
                }
                OperandKind::SystemRegister(SystemRegister {
                    op0: v[0],
                    op1: v[1],
                    crn: v[2],
                    crm: v[3],
                    op2: v[4],
                })
            }
            _ => {
                let (s, l) = find(role::VALUE)?;
                if s != NONE && symbol(usize::from(s)).has(attr::MASK) {
                    return Some(OperandKind::ZaTiles(part_num(self, s, l)? as u8));
                }
                match part_value(self, s, l)? {
                    Val::Text(t) => OperandKind::Name(Name::of(t)?),
                    Val::Num(n) => OperandKind::Immediate(n),
                    Val::Fp(f) => OperandKind::FloatImmediate(f),
                }
            }
        })
    }
}
