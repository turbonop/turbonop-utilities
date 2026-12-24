//! Encoding ([`turbonop_isa::Encode`]): machine instructions built from
//! operands, decoded instructions as machine instructions, and machine
//! instructions encoded at a place, T32's in 16 or 32 bits.

use turbonop_isa::{Encode, EncodeError, Fixup, Lengths, Part, Reference, Resolver, Symbolizer};

use crate::Context;
use crate::isa::{A32, T32};
use crate::machine::{Encoding, IN_IT, MachineInstruction, MachineOperand, MachineOperands, WIDE};
use crate::operand::{self, Kind, Layout, Register, Shift, ShiftKind, Spec, transform};
use crate::{EncodedInstruction, InstructionSet, Opcode, narrow_opcodes, opcode_of, opcodes};
use crate::{defaults, partner, specs};

/// Where a 32-bit T32 encoding's operand comes from in its 16-bit
/// equivalent's (tools/isa-gen's partners).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    /// The 16-bit encoding's operand.
    Narrow(u8),
    /// This register (the 16-bit encoding's is implied).
    Register(u8),
    /// Writeback.
    Writeback,
    /// No shift.
    NoShift,
    /// An immediate of 0.
    Zero,
    /// A shift (of this type) by the 16-bit encoding's operand's register.
    RegisterShift(u8, u8),
    /// Writeback where the 16-bit encoding's register (its first
    /// operand) isn't in its list (its second): LDM's (T1).
    WritebackUnlisted(u8, u8),
}

/// Whether `list` holds `register` (both operands; `None` if they aren't
/// a list and a general-purpose register).
fn listed(register: Option<MachineOperand>, list: Option<MachineOperand>) -> Option<bool> {
    match (register?, list?) {
        (MachineOperand::Register(Register::R(r)), MachineOperand::List(l)) => {
            Some(l.0 >> (r & 15) & 1 == 1)
        }
        _ => None,
    }
}

/// A field a fixup fills.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Field {
    /// A branch's or literal's target (`thumb`: of a T32 instruction).
    Label {
        /// How its fields hold the distance.
        layout: Layout,
        /// Whether the instruction is T32.
        thumb: bool,
    },
    /// MOVW's (`high` clear) or MOVT's 16 bits, the value's low or high
    /// half (`thumb`: of a T32 instruction).
    Move {
        /// MOVT's: the high half.
        high: bool,
        /// Whether the instruction is T32.
        thumb: bool,
    },
}

/// The operands of the form `m` holds, its reference in its place.
pub(crate) fn held_operands(m: &MachineInstruction) -> MachineOperands {
    let i = &m.instruction;
    let (w, thumb) = (i.word(), i.thumb());
    let mut out = MachineOperands::EMPTY;
    for (k, spec) in specs(i.opcode).iter().enumerate() {
        let mut o = operand::operand(spec, w, 0, thumb);
        if let Some(r) = m.reference
            && k == usize::from(m.referring)
        {
            o = if spec.kind == Kind::Label {
                MachineOperand::Address(r)
            } else {
                MachineOperand::Reference(r)
            };
        }
        out.push(o);
    }
    out
}

/// A 16-bit form's operands as its 32-bit form's (`wide`), by `map`.
pub(crate) fn widened(narrow: &[MachineOperand], map: &[Source]) -> MachineOperands {
    let mut out = MachineOperands::EMPTY;
    let at = |j: u8| narrow.get(usize::from(j)).copied();
    for s in map {
        out.push(match *s {
            Source::Narrow(j) => at(j).unwrap_or(crate::machine::BLANK),
            Source::Register(n) => MachineOperand::Register(Register::R(n)),
            Source::Writeback => MachineOperand::Writeback(true),
            Source::NoShift => MachineOperand::Shift(Shift::NONE),
            Source::Zero => MachineOperand::Immediate(0),
            Source::RegisterShift(t, j) => match at(j) {
                Some(MachineOperand::Register(r)) => {
                    MachineOperand::RegisterShift(ShiftKind::from_type(u32::from(t)), r)
                }
                _ => crate::machine::BLANK,
            },
            Source::WritebackUnlisted(n, l) => match listed(at(n), at(l)) {
                Some(listed) => MachineOperand::Writeback(!listed),
                None => crate::machine::BLANK,
            },
        });
    }
    out
}

/// The 32-bit operands `wide` as the 16-bit encoding `narrow`'s, by
/// `map`, if they are some.
fn narrowed(wide: &[MachineOperand], narrow: Opcode, map: &[Source]) -> Option<MachineOperands> {
    let specs = specs(narrow);
    if wide.len() < map.len() {
        return None;
    }
    // (Operands past the map: the bits no operand names, 0.)
    if wide[map.len()..]
        .iter()
        .any(|o| *o != MachineOperand::Field(0))
    {
        return None;
    }
    let mut out = [None; crate::machine::MAX_OPERANDS];
    let mut set = |j: u8, o: MachineOperand| -> Option<()> {
        let slot = out.get_mut(usize::from(j))?;
        match *slot {
            Some(old) if old != o => None,
            _ => {
                *slot = Some(o);
                Some(())
            }
        }
    };
    let mut unlisted = None;
    for (s, &o) in map.iter().zip(wide) {
        match (*s, o) {
            (Source::WritebackUnlisted(n, l), MachineOperand::Writeback(w)) => {
                unlisted = Some((n, l, w));
            }
            (Source::Narrow(j), o) => set(j, o)?,
            (Source::Register(n), MachineOperand::Register(Register::R(r))) if r == n => {}
            (Source::Writeback, MachineOperand::Writeback(true)) => {}
            (Source::NoShift, MachineOperand::Shift(s)) if s == Shift::NONE => {}
            (Source::Zero, MachineOperand::Immediate(0)) => {}
            (Source::RegisterShift(t, j), MachineOperand::RegisterShift(k, r))
                if k == ShiftKind::from_type(u32::from(t)) =>
            {
                set(j, MachineOperand::Register(r))?;
            }
            _ => return None,
        }
    }
    // (The 16-bit form writes back exactly where its register isn't
    // listed.)
    if let Some((n, l, w)) = unlisted {
        let at = |j: u8| out.get(usize::from(j)).copied().flatten();
        if listed(at(n), at(l))? == w {
            return None;
        }
    }
    let mut operands = MachineOperands::EMPTY;
    for (spec, o) in specs.iter().zip(out) {
        match o {
            Some(o) => operands.push(o),
            None if spec.is_other() => operands.push(MachineOperand::Field(0)),
            None => return None,
        }
    }
    Some(operands)
}

/// `opcode`'s word with `operands`, its choices `toggled` where they hold;
/// and which operand is a reference, and its reference.
#[allow(clippy::type_complexity)]
pub(crate) fn build(
    opcode: Opcode,
    operands: &[MachineOperand],
    toggled: u32,
) -> Result<(u32, Option<(u8, Reference)>), EncodeError> {
    let specs = specs(opcode);
    let given = operands.len();
    let full = given == specs.len()
        || given + 1 == specs.len() && specs.last().is_some_and(Spec::is_other);
    if !full {
        return Err(EncodeError::InvalidOperands);
    }
    let e = opcode.encoding();
    let mut w = e.value | (e.sb_value & !e.value & e.sb_mask) | defaults(opcode);
    let mut reference = None;
    for (j, (spec, o)) in specs.iter().zip(operands).enumerate() {
        let j = j as u8;
        match o {
            MachineOperand::Address(r) | MachineOperand::Reference(r) if spec.refers() => {
                if reference.is_some() {
                    return Err(EncodeError::InvalidOperands);
                }
                reference = Some((j, *r));
            }
            _ => {}
        }
        w = operand::put(spec, o, w, j)?;
    }
    let set = if opcode.is_thumb() {
        InstructionSet::T32
    } else {
        InstructionSet::A32
    };
    let holds = |w: u32| {
        opcode_of(set, w) == Some(opcode)
            && specs.iter().zip(operands).all(|(spec, o)| match o {
                MachineOperand::Address(_) | MachineOperand::Reference(_) => true,
                o => operand::operand(spec, w, 0, opcode.is_thumb()) == *o,
            })
            && specs.get(given).is_none_or(|spec| {
                operand::operand(spec, w, 0, opcode.is_thumb()) == MachineOperand::Field(0)
            })
    };
    if toggled != 0 && holds(w ^ toggled) {
        return Ok((w ^ toggled, reference));
    }
    if holds(w) {
        Ok((w, reference))
    } else {
        Err(EncodeError::InvalidOperands)
    }
}

/// The 16-bit encodings that may be `wide`'s (outside an IT block, then
/// inside one): each, and whether it's the inside one.
fn narrow_candidates(wide: Opcode) -> impl Iterator<Item = (Opcode, bool, &'static [Source])> {
    let wide = match wide {
        opcodes::ADR_T2 => opcodes::ADR_T3,
        o => o,
    };
    [false, true].into_iter().flat_map(move |inside| {
        narrow_opcodes().filter_map(move |n| {
            let (w, map) = partner(n, inside)?;
            // (Inside: only where it differs from outside.)
            let differs = !inside || partner(n, false).is_none_or(|(o, _)| o != w);
            (w == wide && differs).then_some((n, inside, map))
        })
    })
}

/// The flags a 16-bit form held for inside an IT block (or not) has.
fn it_flag(narrow: Opcode, inside: bool) -> u8 {
    let differs = partner(narrow, false).map(|p| p.0) != partner(narrow, true).map(|p| p.0);
    if inside && differs { IN_IT } else { 0 }
}

/// `opcode` with `operands`, encoded canonically but for `encoding`'s
/// choices (where they hold).
pub(crate) fn canonical_form(
    opcode: Opcode,
    operands: &[MachineOperand],
    encoding: Encoding,
) -> Result<MachineInstruction, EncodeError> {
    let wide_flag = if encoding.wide { WIDE } else { 0 };
    let make = |opcode: Opcode, (w, reference): (u32, Option<(u8, Reference)>), flags| {
        MachineInstruction {
            reference: reference.map(|r| r.1),
            instruction: EncodedInstruction::of(opcode, w),
            referring: reference.map_or(0, |r| r.0),
            flags,
        }
    };
    if opcode.is_narrow() {
        let inside = partner(opcode, false).is_none() && partner(opcode, true).is_some();
        let built = build(opcode, operands, encoding.toggled)?;
        return Ok(make(opcode, built, it_flag(opcode, inside) | wide_flag));
    }
    // (A wide form whose choices are its own bits holds them.)
    if opcode.is_thumb() && !(encoding.wide && encoding.toggled != 0) {
        for (n, inside, map) in narrow_candidates(opcode) {
            let Some(narrow) = narrowed(operands, n, map) else {
                continue;
            };
            if let Ok(built) = build(n, &narrow, 0) {
                return Ok(make(n, built, it_flag(n, inside) | wide_flag));
            }
        }
    }
    let built = build(opcode, operands, encoding.toggled)?;
    let flags = if opcode.is_thumb() && encoding.toggled != 0 {
        WIDE
    } else {
        wide_flag
    };
    Ok(make(opcode, built, flags))
}

/// The bits `m`'s held word differs from its operands' canonical
/// encoding in.
pub(crate) fn toggled(m: &MachineInstruction) -> u32 {
    let operands = held_operands(m);
    build(m.instruction.opcode, &operands, 0).map_or(0, |(w, _)| m.instruction.word() ^ w)
}

/// A reference's value as the distance a label's field holds, from an
/// instruction at `place`.
fn distance(
    layout: Layout,
    thumb: bool,
    place: u64,
    value: i64,
    operand: u8,
) -> Result<i64, EncodeError> {
    let value = if layout.is_branch() {
        if layout.to_thumb(thumb) {
            value & !1
        } else if value & 1 != 0 {
            return Err(EncodeError::Misaligned { operand });
        } else {
            value
        }
    } else {
        value
    };
    #[allow(clippy::cast_possible_wrap)] // Addresses' bits.
    let base = layout.base(place, thumb) as i64;
    // (Addresses are 32 bits: the distance wraps.)
    Ok(i64::from(value.wrapping_sub(base) as i32))
}

/// The field a reference fills in an instruction of `opcode`, by its spec.
fn field_of(spec: &Spec, opcode: Opcode) -> Field {
    let thumb = opcode.is_thumb();
    if spec.kind == Kind::Label {
        Field::Label {
            layout: Layout::of(spec.param),
            thumb,
        }
    } else {
        Field::Move {
            high: spec.param & transform::MOVE_HIGH != 0,
            thumb,
        }
    }
}

/// `w` (`thumb`: a T32 word) with the fixup's field holding `value`.
fn patch_word(
    field: Field,
    w: u32,
    place: u64,
    value: i64,
    operand: u8,
) -> Result<u32, EncodeError> {
    match field {
        Field::Label { layout, thumb } => {
            layout.put(w, distance(layout, thumb, place, value, operand)?, operand)
        }
        Field::Move { high, thumb } => {
            let v = (if high { value >> 16 } else { value }) as u32 & 0xFFFF;
            let w = operand::set_bits(w, 19, 16, v >> 12);
            Ok(if thumb {
                let w = operand::set_bits(w, 26, 26, v >> 11);
                let w = operand::set_bits(w, 14, 12, v >> 8);
                operand::set_bits(w, 7, 0, v)
            } else {
                operand::set_bits(w, 11, 0, v)
            })
        }
    }
}

/// A form to encode: its opcode, its word (its reference's field 0), and
/// its reference's operand.
#[derive(Clone, Copy)]
struct Form {
    opcode: Opcode,
    word: u32,
    referring: u8,
}

/// `form` with its reference's value in place (if it has one and it's
/// known).
fn finish(
    form: Form,
    reference: Option<Reference>,
    value: Option<i64>,
    place: u64,
) -> Result<u32, EncodeError> {
    let (Some(_), Some(value)) = (reference, value) else {
        return Ok(form.word);
    };
    let spec = specs(form.opcode)
        .get(usize::from(form.referring))
        .ok_or(EncodeError::InvalidOperands)?;
    patch_word(
        field_of(spec, form.opcode),
        form.word,
        place,
        value,
        form.referring,
    )
}

/// The adding and subtracting forms of ADR: the other.
fn other_adr(opcode: Opcode) -> Option<Opcode> {
    Some(match opcode {
        opcodes::ADR_A1 => opcodes::ADR_A2,
        opcodes::ADR_A2 => opcodes::ADR_A1,
        opcodes::ADR_T3 => opcodes::ADR_T2,
        opcodes::ADR_T2 => opcodes::ADR_T3,
        _ => return None,
    })
}

/// `operands` of `opcode` (a 32-bit or A32 form) built and finished;
/// ADR's other form if this one's out of range.
fn finish_built(
    opcode: Opcode,
    operands: &[MachineOperand],
    toggled: u32,
    reference: Option<Reference>,
    value: Option<i64>,
    place: u64,
) -> Result<(Opcode, u32, u8), EncodeError> {
    let (word, referring) = build(opcode, operands, toggled)?;
    let referring = referring.map_or(0, |r| r.0);
    let form = Form {
        opcode,
        word,
        referring,
    };
    match finish(form, reference, value, place) {
        Ok(w) => Ok((opcode, w, referring)),
        Err(e @ EncodeError::OutOfRange { .. }) => {
            let Some(other) = other_adr(opcode) else {
                return Err(e);
            };
            let (word, _) = build(other, operands, 0)?;
            let form = Form {
                opcode: other,
                word,
                referring,
            };
            Ok((other, finish(form, reference, value, place)?, referring))
        }
        Err(e) => Err(e),
    }
}

/// The 16-bit form of `m` (of a 32-bit one) valid at `place` (`inside`:
/// in an IT block), its reference's value `value` in reach: the encoder's
/// choice where `m` doesn't hold the 32-bit one as a choice.
fn narrow_form(
    m: &MachineInstruction,
    inside: bool,
    place: u64,
    value: Option<i64>,
) -> Option<(Opcode, u32, u8)> {
    if m.reference.is_some() && value.is_none() {
        return None;
    }
    let operands = m.operands();
    let wide = m.opcode();
    narrow_candidates(wide)
        .filter(|&(n, _, _)| partner(n, inside).is_some_and(|(w, _)| w == wide))
        .find_map(|(n, _, map)| {
            let narrow = narrowed(&operands, n, map)?;
            let (word, referring) = build(n, &narrow, 0).ok()?;
            let referring = referring.map_or(0, |r| r.0);
            let form = Form {
                opcode: n,
                word,
                referring,
            };
            let w = finish(form, m.reference, value, place).ok()?;
            Some((n, w, referring))
        })
}

/// `m` encoded at `place` (`inside`: in an IT block; `value`: its
/// reference's value, if known): its form's opcode, word, and reference's
/// operand.
fn choose(
    m: &MachineInstruction,
    inside: bool,
    place: u64,
    value: Option<i64>,
) -> Result<(Opcode, u32, u8), EncodeError> {
    let held = m.instruction.opcode;
    let wide_chosen = m.flags & WIDE != 0;
    if held.is_narrow() {
        let held_in = m.flags & IN_IT != 0;
        let here = partner(held, inside).map(|p| p.0);
        let semantic = partner(held, held_in);
        let valid = here == semantic.map(|p| p.0);
        if valid && !wide_chosen || semantic.is_none() {
            let form = Form {
                opcode: held,
                word: m.instruction.word(),
                referring: m.referring,
            };
            match finish(form, m.reference, value, place) {
                Ok(w) => return Ok((held, w, m.referring)),
                // (The 32-bit form reaches further, and in smaller steps.)
                Err(EncodeError::OutOfRange { .. } | EncodeError::Misaligned { .. })
                    if semantic.is_some() => {}
                Err(e) => return Err(e),
            }
        }
        let (wide, map) = semantic.ok_or(EncodeError::InvalidOperands)?;
        let operands = widened(&held_operands(m), map);
        return finish_built(wide, &operands, 0, m.reference, value, place);
    }
    if held.is_thumb()
        && !wide_chosen
        && let Some(form) = narrow_form(m, inside, place, value)
    {
        return Ok(form);
    }
    let form = Form {
        opcode: held,
        word: m.instruction.word(),
        referring: m.referring,
    };
    match finish(form, m.reference, value, place) {
        Ok(w) => Ok((held, w, m.referring)),
        Err(e @ EncodeError::OutOfRange { .. }) => {
            if other_adr(held).is_none() {
                return Err(e);
            }
            finish_built(held, &m.operands(), 0, m.reference, value, place)
        }
        Err(e) => Err(e),
    }
}

/// Which of the semantic operands the reference of the form `opcode`
/// (held for inside an IT block or not) is.
fn semantic_operand(opcode: Opcode, flags: u8, referring: u8) -> u8 {
    if !opcode.is_narrow() {
        return referring;
    }
    partner(opcode, flags & IN_IT != 0)
        .and_then(|(_, map)| map.iter().position(|s| *s == Source::Narrow(referring)))
        .map_or(referring, |k| k as u8)
}

fn encode_at<R: Resolver + ?Sized, F: FnMut(Fixup<Field>)>(
    inside: bool,
    m: &MachineInstruction,
    place: u64,
    resolver: &R,
    out: &mut [u8],
    mut fixups: F,
) -> Result<EncodedInstruction, EncodeError> {
    let value = m.reference.and_then(|r| resolver.value(&r));
    let (opcode, word, referring) = choose(m, inside, place, value)?;
    let encoded = EncodedInstruction::of(opcode, word);
    let bytes = encoded.bytes();
    out.get_mut(..bytes.len())
        .ok_or(EncodeError::Truncated {
            needed: bytes.len() as u32,
        })?
        .copy_from_slice(bytes);
    if let Some(reference) = m.reference {
        let spec = specs(opcode)
            .get(usize::from(referring))
            .ok_or(EncodeError::InvalidOperands)?;
        let field = field_of(spec, opcode);
        // A PC-relative reference that resolves is encoded; an absolute
        // one is a fixup still (an image relocates it).
        if value.is_none() || matches!(field, Field::Move { .. }) {
            let flags = if opcode == m.instruction.opcode {
                m.flags
            } else {
                0
            };
            fixups(Fixup {
                offset: 0,
                field,
                operand: semantic_operand(opcode, flags, referring),
                reference,
            });
        }
    }
    Ok(encoded)
}

fn machine_instruction_at<S: Symbolizer + ?Sized>(
    inside: bool,
    i: &EncodedInstruction,
    place: u64,
    symbols: &S,
) -> MachineInstruction {
    let opcode = i.opcode;
    let mut m = MachineInstruction {
        reference: None,
        instruction: *i,
        referring: 0,
        flags: if opcode.is_narrow() {
            it_flag(opcode, inside)
        } else {
            0
        },
    };
    let w = i.word();
    let thumb = i.thumb();
    let mut value = None;
    if let Some((k, spec)) = specs(opcode).iter().enumerate().find(|(_, s)| s.refers()) {
        let k = k as u8;
        let reference = if spec.kind == Kind::Label {
            let layout = Layout::of(spec.param);
            let target = layout.target(w, place, thumb);
            #[allow(clippy::cast_possible_wrap)] // Addresses' bits.
            let d = layout.distance(w);
            let r = symbols.number(place, d).unwrap_or_else(|| {
                let mut r = symbols.address(target);
                if layout.is_branch() && layout.to_thumb(thumb) {
                    r.addend = r.addend.wrapping_add(1);
                }
                r
            });
            #[allow(clippy::cast_possible_wrap)] // Addresses' bits.
            let thumb_bit = i64::from(layout.is_branch() && layout.to_thumb(thumb));
            value = Some(target as i64 | thumb_bit);
            Some(r)
        } else {
            let imm = match operand::operand(spec, w, 0, thumb) {
                MachineOperand::Immediate(v) => v,
                _ => 0,
            };
            symbols.number(place, imm).map(|mut r| {
                if r.part == Part::Whole {
                    let shift = if spec.param & transform::MOVE_HIGH != 0 {
                        16
                    } else {
                        0
                    };
                    r = r.part(Part::Bits {
                        shift,
                        width: 16,
                        adjusted: false,
                        checked: false,
                    });
                }
                r
            })
        };
        if let Some(r) = reference {
            let zero = match spec.kind {
                Kind::Label => Layout::of(spec.param).zeroed(w, k),
                _ => operand::put(spec, &MachineOperand::Reference(r), w, k),
            };
            if let Ok(zero) = zero {
                m.instruction = EncodedInstruction::of(opcode, zero);
                m.reference = Some(r);
                m.referring = k;
            }
        }
    }
    // A 32-bit T32 form where the 16-bit one would do: a choice.
    if thumb && !opcode.is_narrow() {
        let narrow = narrow_candidates(opcode).next().is_some();
        if narrow && (toggled(&m) != 0 || narrow_form(&m, inside, place, value).is_some()) {
            m.flags |= WIDE;
        }
    }
    m
}

/// The bytes of a NOP: A32's.
const A32_NOP: u32 = 0xE320_F000;
/// T32's 16-bit NOP.
const T16_NOP: u16 = 0xBF00;
/// T32's 32-bit NOP (`nop.w`).
const T32_NOP: [u16; 2] = [0xF3AF, 0x8000];

impl Encode for A32 {
    type MachineInstruction = MachineInstruction;
    type Field = Field;

    /// Its operands; a label (a branch's target, a literal's, ADR's) is
    /// the reference `symbols.number` gives at the instruction (a
    /// relocation there), else `symbols.address` of the address (a branch
    /// to T32 code's with the Thumb bit); MOVW's and MOVT's 16 bits a
    /// reference where `symbols.number` gives one.
    fn machine_instruction<S: Symbolizer + ?Sized>(
        &self,
        _: &Context,
        i: &EncodedInstruction,
        place: u64,
        symbols: &S,
    ) -> MachineInstruction {
        machine_instruction_at(false, i, place, symbols)
    }

    fn encode<R: Resolver + ?Sized, F: FnMut(Fixup<Field>)>(
        &self,
        _: &Context,
        m: &MachineInstruction,
        place: u64,
        resolver: &R,
        out: &mut [u8],
        fixups: F,
    ) -> Result<EncodedInstruction, EncodeError> {
        if m.instruction.thumb() {
            return Err(EncodeError::InvalidOperands);
        }
        encode_at(false, m, place, resolver, out, fixups)
    }

    fn patch(
        &self,
        fixup: &Fixup<Field>,
        place: u64,
        value: i64,
        bytes: &mut [u8],
    ) -> Result<(), EncodeError> {
        patch_bytes(fixup, place, value, bytes)
    }

    fn padding(&self, _: &Context, out: &mut [u8]) -> Result<(), EncodeError> {
        if !out.len().is_multiple_of(4) {
            return Err(EncodeError::Unsupported);
        }
        for nop in out.as_chunks_mut::<4>().0 {
            *nop = A32_NOP.to_le_bytes();
        }
        Ok(())
    }

    #[inline]
    fn lengths(&self, _: &Context, _: &MachineInstruction) -> Lengths {
        Lengths::exactly(4)
    }
}

impl Encode for T32 {
    type MachineInstruction = MachineInstruction;
    type Field = Field;

    /// As [`A32`]'s; a 16-bit form held for the IT block `cx` says it's in
    /// (or not), and a 32-bit form where the 16-bit one would do (in
    /// reach, valid here) held as a choice ([`Encoding::wide`]).
    fn machine_instruction<S: Symbolizer + ?Sized>(
        &self,
        cx: &Context,
        i: &EncodedInstruction,
        place: u64,
        symbols: &S,
    ) -> MachineInstruction {
        machine_instruction_at(cx.in_it_block(place), i, place, symbols)
    }

    /// Its 16-bit form where it does the same at `place` (inside an IT
    /// block or not, as `cx` says) and its label, if it has one, resolves
    /// in reach, unless the 32-bit one is a choice; else its 32-bit form.
    /// An unresolved reference's instruction keeps the form it holds.
    fn encode<R: Resolver + ?Sized, F: FnMut(Fixup<Field>)>(
        &self,
        cx: &Context,
        m: &MachineInstruction,
        place: u64,
        resolver: &R,
        out: &mut [u8],
        fixups: F,
    ) -> Result<EncodedInstruction, EncodeError> {
        if !m.instruction.thumb() {
            return Err(EncodeError::InvalidOperands);
        }
        encode_at(cx.in_it_block(place), m, place, resolver, out, fixups)
    }

    fn patch(
        &self,
        fixup: &Fixup<Field>,
        place: u64,
        value: i64,
        bytes: &mut [u8],
    ) -> Result<(), EncodeError> {
        patch_bytes(fixup, place, value, bytes)
    }

    /// 32-bit NOPs, and a 16-bit one for an odd halfword.
    fn padding(&self, _: &Context, out: &mut [u8]) -> Result<(), EncodeError> {
        if !out.len().is_multiple_of(2) {
            return Err(EncodeError::Unsupported);
        }
        let (words, rest) = out.as_chunks_mut::<4>();
        for nop in words {
            let [a, b] = T32_NOP[0].to_le_bytes();
            let [c, d] = T32_NOP[1].to_le_bytes();
            *nop = [a, b, c, d];
        }
        if let Some(half) = rest.first_chunk_mut::<2>() {
            *half = T16_NOP.to_le_bytes();
        }
        Ok(())
    }

    fn lengths(&self, _: &Context, m: &MachineInstruction) -> Lengths {
        let held = m.instruction.opcode;
        let both = if held.is_narrow() {
            partner(held, false).is_some() || partner(held, true).is_some()
        } else {
            // (Its operands fit a 16-bit form, inside an IT block or out.)
            let operands = m.operands();
            m.flags & WIDE == 0
                && narrow_candidates(m.opcode()).any(|(n, _, map)| {
                    narrowed(&operands, n, map).is_some_and(|o| build(n, &o, 0).is_ok())
                })
        };
        if both {
            Lengths {
                shortest: 2,
                longest: 4,
            }
        } else {
            Lengths::exactly(held.size() as u32)
        }
    }
}

/// [`Encode::patch`]: the instruction's word from `bytes`, patched, back.
fn patch_bytes(
    fixup: &Fixup<Field>,
    place: u64,
    value: i64,
    bytes: &mut [u8],
) -> Result<(), EncodeError> {
    let (thumb, narrow) = match fixup.field {
        Field::Label { layout, thumb } => (thumb, layout.is_narrow()),
        Field::Move { thumb, .. } => (thumb, false),
    };
    let len = if narrow { 2 } else { 4 };
    let b = bytes
        .get_mut(..len)
        .ok_or(EncodeError::Truncated { needed: len as u32 })?;
    let half = |k: usize| u32::from(u16::from_le_bytes([b[k], b[k + 1]]));
    let w = match (thumb, narrow) {
        (_, true) => half(0),
        (true, false) => half(0) << 16 | half(2),
        (false, false) => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
    };
    let w = patch_word(fixup.field, w, place, value, fixup.operand)?;
    match (thumb, narrow) {
        (_, true) => b.copy_from_slice(&(w as u16).to_le_bytes()),
        (true, false) => {
            let [x, y] = ((w >> 16) as u16).to_le_bytes();
            let [z, t] = (w as u16).to_le_bytes();
            b.copy_from_slice(&[x, y, z, t]);
        }
        (false, false) => b.copy_from_slice(&w.to_le_bytes()),
    }
    Ok(())
}
